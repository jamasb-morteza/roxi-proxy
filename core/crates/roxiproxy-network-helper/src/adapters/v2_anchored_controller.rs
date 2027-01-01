//! Real IPC v2 controller backed by `ProvisionedNamespace`, `AnchoredRouteBackend`,
//! `RouteLifecycle`, and `DaemonIncarnationVerifier` (`RP-06B.07`).
//!
//! Never installed automatically in the capability-free status service
//! (`privileged_service.rs`). Supports explicit `new_host` (root + trusted
//! `/sys/fs/cgroup/roxiproxy.slice`) and `new_fixture` (isolated mapped
//! user/mount/net namespace + delegated user scope) modes.
use super::{
    anchored_route::AnchoredRouteBackend,
    daemon_incarnation_verifier::DaemonIncarnationVerifier,
    host_attestation::{
        boot_id, mapped_parent_uid, ns_identity, require_host_controller, trusted_directory,
    },
    provision_ledger::{ProvisionLedger, private_directory},
    provisioned_namespace::ProvisionedNamespace,
    v2_admission::{verify_v2_activate_admission, verify_v2_provision_admission},
    whole_device_tun::WholeDeviceTunManager,
};
use crate::{
    actions::{
        OwnershipJournal, RouteLifecycle, open_anchored_route_lifecycle,
        open_anchored_route_lifecycle_fixture, recover_associated_scope,
        recover_associated_scope_fixture,
    },
    contracts::{
        ActivateRouteParams, BackendError, NetworkHelperV2Controller, ProvisionScopeParams,
        V2RoutePlanResolver,
    },
    dto::{AnchoredRoutePlanDto, CombinedRecoveryRequest},
    models::{Owner, RevisionFence, RouteKey, RouteOwner, RouteSpec},
};
use roxiproxy_ipc::dto::{
    DnsStrategyV2, NETWORK_HELPER_VERSION_V2, NetworkHelperRefusalCode, NetworkHelperReplyV2,
    RevokeReasonV2, TunRouteModeV2,
};
use std::{
    collections::HashMap,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};

fn read_proc_start_ticks(pid: u32) -> Result<u64, BackendError> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| BackendError)?;
    let (_, tail) = raw.rsplit_once(')').ok_or(BackendError)?;
    tail.split_whitespace()
        .nth(19)
        .ok_or(BackendError)?
        .parse()
        .map_err(|_| BackendError)
}

enum SessionPhase {
    Quarantined {
        namespace: ProvisionedNamespace,
    },
    Active {
        lifecycle: RouteLifecycle<AnchoredRouteBackend>,
        spec: RouteSpec,
        #[allow(dead_code)]
        dns_strategy: DnsStrategyV2,
    },
    RevokedQuarantined {
        namespace: ProvisionedNamespace,
    },
    RevokedRoute {
        lifecycle: RouteLifecycle<AnchoredRouteBackend>,
        spec: RouteSpec,
    },
    RecoveryRequired {
        #[allow(dead_code)]
        lifecycle: Option<RouteLifecycle<AnchoredRouteBackend>>,
    },
}

struct AnchoredSession {
    lease_id: String,
    owner: Owner,
    revision: u64,
    application_revision: u64,
    group_revision: Option<u64>,
    profile_revision: u64,
    phase: SessionPhase,
}

struct ControllerState {
    sessions: HashMap<(u64, u64), AnchoredSession>,
    high_water: HashMap<u64, u64>,
}

pub struct AnchoredV2Controller {
    state_dir: PathBuf,
    allowed_uid: u32,
    fixture: bool,
    verifier: Arc<DaemonIncarnationVerifier>,
    resolver: Arc<dyn V2RoutePlanResolver>,
    tun: Arc<WholeDeviceTunManager>,
    state: Mutex<ControllerState>,
}

impl AnchoredV2Controller {
    /// Production host-root constructor. Never invoked by capability-free status mode.
    pub fn new_host(
        state_dir: &Path,
        allowed_uid: u32,
        verifier: Arc<DaemonIncarnationVerifier>,
        resolver: Arc<dyn V2RoutePlanResolver>,
    ) -> Result<Self, BackendError> {
        Self::new_host_detailed(state_dir, allowed_uid, verifier, resolver, None)
            .map_err(|_| BackendError)
    }

    pub(crate) fn new_host_detailed(
        state_dir: &Path,
        allowed_uid: u32,
        verifier: Arc<DaemonIncarnationVerifier>,
        resolver: Arc<dyn V2RoutePlanResolver>,
        tun: Option<Arc<WholeDeviceTunManager>>,
    ) -> Result<Self, &'static str> {
        require_host_controller().map_err(|_| "host controller namespace check failed")?;
        trusted_directory(state_dir).map_err(|_| "helper state directory failed trust check")?;
        trusted_directory(Path::new("/sys/fs/cgroup/roxiproxy.slice"))
            .map_err(|_| "roxiproxy.slice failed trust check")?;
        Self::open_inner_detailed(state_dir, allowed_uid, false, verifier, resolver, tun)
    }

    /// Isolated QA fixture constructor for private mapped user/mount/net namespaces.
    pub fn new_fixture(
        state_dir: &Path,
        allowed_uid: u32,
        verifier: Arc<DaemonIncarnationVerifier>,
        resolver: Arc<dyn V2RoutePlanResolver>,
    ) -> Result<Self, BackendError> {
        crate::actions::native_fixture_launcher::check_fixture_context()?;
        private_directory(state_dir)?;
        if allowed_uid != mapped_parent_uid()? {
            return Err(BackendError);
        }
        Self::open_inner_detailed(state_dir, allowed_uid, true, verifier, resolver, None)
            .map_err(|_| BackendError)
    }

    fn open_inner_detailed(
        state_dir: &Path,
        allowed_uid: u32,
        fixture: bool,
        verifier: Arc<DaemonIncarnationVerifier>,
        resolver: Arc<dyn V2RoutePlanResolver>,
        tun: Option<Arc<WholeDeviceTunManager>>,
    ) -> Result<Self, &'static str> {
        if allowed_uid == 0 || allowed_uid == u32::MAX || !state_dir.is_absolute() {
            return Err("invalid allowed_uid or state directory path");
        }
        let canonical =
            fs::canonicalize(state_dir).map_err(|_| "state directory canonicalize failed")?;
        if canonical != state_dir {
            return Err("state directory path is not canonical");
        }
        verifier
            .verify_live_incarnation()
            .map_err(|_| "live daemon incarnation verification failed")?;
        if verifier.expected_metadata().uid != allowed_uid {
            return Err("daemon incarnation uid mismatch");
        }

        // Seed monotonic generation high-water marks from durable stores and
        // fail closed if any unresolved same-boot state remains.
        let mut high_water: HashMap<u64, u64> = HashMap::new();
        {
            let ledger =
                ProvisionLedger::open(&canonical).map_err(|_| "provision ledger open failed")?;
            ledger
                .retire_prior_boots()
                .map_err(|_| "provision ledger prior-boot retirement failed")?;
            ledger
                .require_clear()
                .map_err(|_| "provision ledger has unresolved same-boot state")?;
            for rec in ledger
                .records()
                .map_err(|_| "provision ledger read failed")?
            {
                high_water
                    .entry(rec.key.slot)
                    .and_modify(|h| *h = (*h).max(rec.key.generation))
                    .or_insert(rec.key.generation);
            }
            let journal =
                OwnershipJournal::open(&canonical).map_err(|_| "ownership journal open failed")?;
            if !journal.is_empty() {
                return Err("ownership journal is not empty");
            }
            for (&slot, &generation) in journal.generations() {
                high_water
                    .entry(slot)
                    .and_modify(|h| *h = (*h).max(generation))
                    .or_insert(generation);
            }
        }

        let tun = tun.unwrap_or_else(|| {
            Arc::new(WholeDeviceTunManager::new(
                canonical.clone(),
                allowed_uid,
                fixture,
            ))
        });

        Ok(Self {
            state_dir: canonical,
            allowed_uid,
            fixture,
            verifier,
            resolver,
            tun,
            state: Mutex::new(ControllerState {
                sessions: HashMap::new(),
                high_water,
            }),
        })
    }

    fn verify_owner(&self, owner: Owner) -> bool {
        owner.uid == self.allowed_uid && owner.pid > 0
    }

    fn build_route_spec(
        &self,
        namespace: &ProvisionedNamespace,
        application_revision: u64,
        group_revision: Option<u64>,
        profile_revision: u64,
    ) -> Result<RouteSpec, BackendError> {
        let record = namespace.record();
        let scope_id = record.scope.ok_or(BackendError)?;
        let net_id = record.network.ok_or(BackendError)?;
        let keeper_pid = namespace.keeper_pid();
        let start_ticks = read_proc_start_ticks(keeper_pid)?;
        let (user_device, user_inode) =
            ns_identity(Path::new(&format!("/proc/{keeper_pid}/ns/user")))?;
        Ok(RouteSpec {
            key: record.key,
            owner: RouteOwner {
                peer: Owner {
                    uid: self.allowed_uid,
                    pid: keeper_pid,
                },
                start_ticks,
                scope_device: scope_id.0,
                scope_inode: scope_id.1,
                net_device: net_id.0,
                net_inode: net_id.1,
                user_device,
                user_inode,
                boot_id: boot_id()?,
            },
            revisions: RevisionFence {
                application: application_revision,
                group: group_revision,
                profile: profile_revision,
            },
        })
    }
}

impl NetworkHelperV2Controller for AnchoredV2Controller {
    fn status(&self, owner: Owner) -> NetworkHelperReplyV2 {
        if !self.verify_owner(owner) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "unauthorized peer",
            );
        }
        let active_sessions = self
            .state
            .lock()
            .map(|s| s.sessions.len() as u32)
            .unwrap_or(0)
            + u32::from(self.tun.is_active());
        NetworkHelperReplyV2::Status {
            routing_enabled: true,
            mutation_supported: true,
            ipc_version: NETWORK_HELPER_VERSION_V2,
            active_sessions,
        }
    }

    fn provision_anchored_scope(
        &self,
        owner: Owner,
        params: ProvisionScopeParams<'_>,
    ) -> NetworkHelperReplyV2 {
        if !self.verify_owner(owner) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "unauthorized peer",
            );
        }
        if let Err(code) = verify_v2_provision_admission(
            &self.verifier,
            params.slot,
            params.generation,
            params.proof,
            params.reviewed_executable_stamp,
            params.argv_digest,
        ) {
            return NetworkHelperReplyV2::refused(code, "provision admission rejected");
        }

        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => {
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    "controller state lock poisoned",
                );
            }
        };
        if guard.sessions.keys().any(|(slot, _)| *slot == params.slot) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::ScopeOccupied,
                "slot already has an active or unreleased scope",
            );
        }
        if guard
            .high_water
            .get(&params.slot)
            .is_some_and(|high| params.generation <= *high)
        {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::InvalidRequest,
                "generation must strictly exceed slot high-water mark",
            );
        }

        let key = RouteKey {
            slot: params.slot,
            generation: params.generation,
        };
        let provisioned = if self.fixture {
            ProvisionedNamespace::provision_anchored_fixture(&self.state_dir, key)
        } else {
            ProvisionedNamespace::provision(&self.state_dir, key)
        };
        let namespace = match provisioned {
            Ok(ns) => ns,
            Err(_) => {
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    "failed to provision anchored quarantined namespace",
                );
            }
        };

        let lease_id = format!("rp2-{}-{}", params.slot, params.generation);
        guard.high_water.insert(params.slot, params.generation);
        guard.sessions.insert(
            (params.slot, params.generation),
            AnchoredSession {
                lease_id: lease_id.clone(),
                owner,
                revision: 1,
                application_revision: params.proof.application_revision,
                group_revision: params.proof.group_revision,
                profile_revision: params.proof.profile_revision,
                phase: SessionPhase::Quarantined { namespace },
            },
        );
        NetworkHelperReplyV2::Quarantined {
            slot: params.slot,
            generation: params.generation,
            lease_id,
            revision: 1,
            review_digest: params.review_digest.to_owned(),
        }
    }

    fn activate_anchored_route(
        &self,
        owner: Owner,
        params: ActivateRouteParams<'_>,
    ) -> NetworkHelperReplyV2 {
        if !self.verify_owner(owner) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "unauthorized peer",
            );
        }
        let binding = params.provider_bridge_binding;
        if let Err(code) = verify_v2_activate_admission(
            &self.verifier,
            params.slot,
            params.generation,
            params.proof,
            &binding.profile_id,
            binding.profile_revision,
            &binding.bridge_digest,
        ) {
            return NetworkHelperReplyV2::refused(code, "activation admission rejected");
        }

        let plan = match self
            .resolver
            .resolve_route_plan(binding, params.route_spec_digest)
        {
            Ok(plan) => plan,
            Err(code) => return NetworkHelperReplyV2::refused(code, "route plan rejected"),
        };
        if plan.validate().is_err()
            || plan.egress_ifname != binding.egress_ifname
            || plan.ipv4.is_some() != binding.has_ipv4
            || plan.ipv6.is_some() != binding.has_ipv6
        {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::InvalidRequest,
                "resolved route plan does not match binding",
            );
        }

        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => {
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    "controller state lock poisoned",
                );
            }
        };
        let key_tuple = (params.slot, params.generation);
        let Some(existing) = guard.sessions.get(&key_tuple) else {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "no quarantined scope for slot/generation",
            );
        };
        if existing.owner != owner {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "session owner mismatch",
            );
        }
        if !matches!(existing.phase, SessionPhase::Quarantined { .. }) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::ScopeOccupied,
                "scope is not in quarantined state",
            );
        }
        if params.proof.application_revision != existing.application_revision
            || params.proof.group_revision != existing.group_revision
            || params.proof.profile_revision != existing.profile_revision
        {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::RevisionStale,
                "admission proof revisions do not match quarantined session",
            );
        }

        // Remove entry temporarily so we can move out `ProvisionedNamespace` on handover.
        let mut session = guard.sessions.remove(&key_tuple).unwrap();
        let mut namespace = match session.phase {
            SessionPhase::Quarantined { namespace } => namespace,
            _ => unreachable!(),
        };

        let route_key = RouteKey {
            slot: params.slot,
            generation: params.generation,
        };
        if let Err(code) =
            self.resolver
                .prepare_namespace_link(route_key, namespace.network_file(), binding)
        {
            session.phase = SessionPhase::Quarantined { namespace };
            guard.sessions.insert(key_tuple, session);
            return NetworkHelperReplyV2::refused(code, "failed to prepare namespace link");
        }

        let spec = match self.build_route_spec(
            &namespace,
            session.application_revision,
            session.group_revision,
            session.profile_revision,
        ) {
            Ok(spec) => spec,
            Err(_) => {
                session.phase = SessionPhase::Quarantined { namespace };
                guard.sessions.insert(key_tuple, session);
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    "failed to attest scope process identity",
                );
            }
        };

        if namespace.associate_route(spec, self.allowed_uid).is_err() {
            session.phase = SessionPhase::Quarantined { namespace };
            guard.sessions.insert(key_tuple, session);
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "failed to associate route with anchored scope",
            );
        }

        if namespace.into_route_handover().is_err() {
            session.phase = SessionPhase::RecoveryRequired { lifecycle: None };
            let lease_id = session.lease_id.clone();
            guard.sessions.insert(key_tuple, session);
            return NetworkHelperReplyV2::RecoveryRequired {
                slot: params.slot,
                generation: params.generation,
                lease_id,
                code: NetworkHelperRefusalCode::AnchorInvalid,
                detail: "route handover failed; quarantine retained".to_owned(),
            };
        }

        let plan_dto = AnchoredRoutePlanDto::from(&plan);
        let opened = if self.fixture {
            open_anchored_route_lifecycle_fixture(
                &self.state_dir,
                self.allowed_uid,
                Some((spec, plan_dto)),
            )
        } else {
            open_anchored_route_lifecycle(&self.state_dir, self.allowed_uid, Some((spec, plan_dto)))
        };
        let mut lifecycle = match opened {
            Ok(lc) => lc,
            Err(_) => {
                session.phase = SessionPhase::RecoveryRequired { lifecycle: None };
                let lease_id = session.lease_id.clone();
                guard.sessions.insert(key_tuple, session);
                return NetworkHelperReplyV2::RecoveryRequired {
                    slot: params.slot,
                    generation: params.generation,
                    lease_id,
                    code: NetworkHelperRefusalCode::AnchorInvalid,
                    detail: "anchored route lifecycle failed to open; quarantine retained"
                        .to_owned(),
                };
            }
        };

        let now = Instant::now();
        let applied = (|| {
            let receipt = lifecycle.admit(spec, spec.owner, spec.revisions, true, now)?;
            lifecycle.apply(receipt, spec.owner, spec.revisions, now)
        })();
        if applied.is_err() {
            session.phase = SessionPhase::RecoveryRequired {
                lifecycle: Some(lifecycle),
            };
            let lease_id = session.lease_id.clone();
            guard.sessions.insert(key_tuple, session);
            return NetworkHelperReplyV2::RecoveryRequired {
                slot: params.slot,
                generation: params.generation,
                lease_id,
                code: NetworkHelperRefusalCode::ForeignObjectConflict,
                detail: "route activation failed; deny-only guard retained".to_owned(),
            };
        }

        session.revision += 1;
        let revision = session.revision;
        let lease_id = session.lease_id.clone();
        session.phase = SessionPhase::Active {
            lifecycle,
            spec,
            dns_strategy: params.dns_strategy,
        };
        guard.sessions.insert(key_tuple, session);
        NetworkHelperReplyV2::Activated {
            slot: params.slot,
            generation: params.generation,
            lease_id,
            revision,
            route_spec_digest: params.route_spec_digest.to_owned(),
            dns_strategy: params.dns_strategy,
        }
    }

    fn verify_live_session(
        &self,
        owner: Owner,
        slot: u64,
        generation: u64,
        lease_id: &str,
        expected_revision: u64,
    ) -> NetworkHelperReplyV2 {
        if !self.verify_owner(owner) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "unauthorized peer",
            );
        }
        if self.verifier.verify_live_incarnation().is_err() {
            return NetworkHelperReplyV2::DegradedUnverified {
                slot,
                generation,
                lease_id: lease_id.to_owned(),
                code: NetworkHelperRefusalCode::IncarnationRejected,
                detail: "daemon incarnation is no longer live".to_owned(),
            };
        }
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => {
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    "controller state lock poisoned",
                );
            }
        };
        let Some(session) = guard.sessions.get(&(slot, generation)) else {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "unknown session",
            );
        };
        if session.owner != owner {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "session owner mismatch",
            );
        }
        if session.lease_id != lease_id || session.revision != expected_revision {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::RevisionStale,
                "session lease or revision mismatch",
            );
        }
        match &session.phase {
            SessionPhase::Active {
                lifecycle, spec, ..
            } => match lifecycle.backend().read_active_egress_packets(spec) {
                Ok(egress_packets) => NetworkHelperReplyV2::Verified {
                    slot,
                    generation,
                    lease_id: lease_id.to_owned(),
                    revision: session.revision,
                    egress_packets,
                    // `read_active_egress_packets` calls `open_active_scope`, which strictly
                    // verifies the egress chain policy is `drop` with zero unauthorized rules.
                    leak_packets: 0,
                },
                Err(_) => NetworkHelperReplyV2::DegradedUnverified {
                    slot,
                    generation,
                    lease_id: lease_id.to_owned(),
                    code: NetworkHelperRefusalCode::ForeignObjectConflict,
                    detail: "active route or nft table verification failed".to_owned(),
                },
            },
            _ => NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "session is not in active state",
            ),
        }
    }

    fn revoke_anchored_route(
        &self,
        owner: Owner,
        slot: u64,
        generation: u64,
        lease_id: &str,
        reason: RevokeReasonV2,
    ) -> NetworkHelperReplyV2 {
        if !self.verify_owner(owner) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "unauthorized peer",
            );
        }
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => {
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    "controller state lock poisoned",
                );
            }
        };
        let key_tuple = (slot, generation);
        let Some(existing) = guard.sessions.get(&key_tuple) else {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "unknown session",
            );
        };
        if existing.owner != owner {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "session owner mismatch",
            );
        }
        if existing.lease_id != lease_id {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "lease mismatch",
            );
        }

        let mut session = guard.sessions.remove(&key_tuple).unwrap();
        match session.phase {
            SessionPhase::Quarantined { namespace } => {
                session.revision += 1;
                session.phase = SessionPhase::RevokedQuarantined { namespace };
                guard.sessions.insert(key_tuple, session);
                NetworkHelperReplyV2::Revoked {
                    slot,
                    generation,
                    lease_id: lease_id.to_owned(),
                    reason,
                }
            }
            SessionPhase::Active {
                mut lifecycle,
                spec,
                ..
            } => {
                if lifecycle.revoke(spec, spec.owner).is_err() {
                    session.phase = SessionPhase::RecoveryRequired {
                        lifecycle: Some(lifecycle),
                    };
                    guard.sessions.insert(key_tuple, session);
                    return NetworkHelperReplyV2::RecoveryRequired {
                        slot,
                        generation,
                        lease_id: lease_id.to_owned(),
                        code: NetworkHelperRefusalCode::ForeignObjectConflict,
                        detail: "route revoke failed; recovery required".to_owned(),
                    };
                }
                session.revision += 1;
                session.phase = SessionPhase::RevokedRoute { lifecycle, spec };
                guard.sessions.insert(key_tuple, session);
                NetworkHelperReplyV2::Revoked {
                    slot,
                    generation,
                    lease_id: lease_id.to_owned(),
                    reason,
                }
            }
            SessionPhase::RevokedQuarantined { .. } | SessionPhase::RevokedRoute { .. } => {
                guard.sessions.insert(key_tuple, session);
                NetworkHelperReplyV2::Revoked {
                    slot,
                    generation,
                    lease_id: lease_id.to_owned(),
                    reason,
                }
            }
            SessionPhase::RecoveryRequired { .. } => {
                guard.sessions.insert(key_tuple, session);
                NetworkHelperReplyV2::RecoveryRequired {
                    slot,
                    generation,
                    lease_id: lease_id.to_owned(),
                    code: NetworkHelperRefusalCode::AnchorInvalid,
                    detail: "session requires explicit recovery".to_owned(),
                }
            }
        }
    }

    fn release_anchored_scope(
        &self,
        owner: Owner,
        slot: u64,
        generation: u64,
        lease_id: &str,
    ) -> NetworkHelperReplyV2 {
        if !self.verify_owner(owner) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "unauthorized peer",
            );
        }
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => {
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    "controller state lock poisoned",
                );
            }
        };
        let key_tuple = (slot, generation);
        let Some(existing) = guard.sessions.get(&key_tuple) else {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "unknown session",
            );
        };
        if existing.owner != owner {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "session owner mismatch",
            );
        }
        if existing.lease_id != lease_id {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "lease mismatch",
            );
        }
        if matches!(existing.phase, SessionPhase::Active { .. }) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::ScopeOccupied,
                "must revoke active route before releasing scope",
            );
        }
        if matches!(existing.phase, SessionPhase::RecoveryRequired { .. }) {
            return NetworkHelperReplyV2::RecoveryRequired {
                slot,
                generation,
                lease_id: lease_id.to_owned(),
                code: NetworkHelperRefusalCode::AnchorInvalid,
                detail: "session requires explicit recovery before release".to_owned(),
            };
        }

        let mut session = guard.sessions.remove(&key_tuple).unwrap();
        match session.phase {
            SessionPhase::Quarantined { namespace }
            | SessionPhase::RevokedQuarantined { namespace } => {
                if namespace.release().is_err() {
                    session.phase = SessionPhase::RecoveryRequired { lifecycle: None };
                    guard.sessions.insert(key_tuple, session);
                    return NetworkHelperReplyV2::RecoveryRequired {
                        slot,
                        generation,
                        lease_id: lease_id.to_owned(),
                        code: NetworkHelperRefusalCode::ForeignObjectConflict,
                        detail: "failed to release quarantined scope".to_owned(),
                    };
                }
                NetworkHelperReplyV2::Released {
                    slot,
                    generation,
                    lease_id: lease_id.to_owned(),
                }
            }
            SessionPhase::RevokedRoute {
                mut lifecycle,
                spec,
            } => {
                if lifecycle.release(spec, spec.owner).is_err() {
                    session.phase = SessionPhase::RecoveryRequired {
                        lifecycle: Some(lifecycle),
                    };
                    guard.sessions.insert(key_tuple, session);
                    return NetworkHelperReplyV2::RecoveryRequired {
                        slot,
                        generation,
                        lease_id: lease_id.to_owned(),
                        code: NetworkHelperRefusalCode::ForeignObjectConflict,
                        detail: "failed to release empty route guard; scope preserved".to_owned(),
                    };
                }
                drop(lifecycle);
                let req = CombinedRecoveryRequest {
                    key: spec.key,
                    allowed_uid: self.allowed_uid,
                };
                let recovered = if self.fixture {
                    recover_associated_scope_fixture(&self.state_dir, req)
                } else {
                    recover_associated_scope(&self.state_dir, req)
                };
                if recovered.is_err() {
                    session.phase = SessionPhase::RecoveryRequired { lifecycle: None };
                    guard.sessions.insert(key_tuple, session);
                    return NetworkHelperReplyV2::RecoveryRequired {
                        slot,
                        generation,
                        lease_id: lease_id.to_owned(),
                        code: NetworkHelperRefusalCode::ForeignObjectConflict,
                        detail: "failed to unmount anchor or remove empty cgroup".to_owned(),
                    };
                }
                NetworkHelperReplyV2::Released {
                    slot,
                    generation,
                    lease_id: lease_id.to_owned(),
                }
            }
            SessionPhase::Active { .. } | SessionPhase::RecoveryRequired { .. } => unreachable!(),
        }
    }

    fn whole_device_tun_status(&self, owner: Owner) -> NetworkHelperReplyV2 {
        if !self.verify_owner(owner) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "unauthorized peer",
            );
        }
        self.tun.status()
    }

    fn start_whole_device_tun(
        &self,
        owner: Owner,
        profile_id: &str,
        profile_revision: u64,
        loopback_port: u16,
        bypass_ips: &[IpAddr],
        route_mode: TunRouteModeV2,
    ) -> NetworkHelperReplyV2 {
        if !self.verify_owner(owner) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "unauthorized peer",
            );
        }
        if self.verifier.verify_live_incarnation().is_err() {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "daemon incarnation is no longer live",
            );
        }
        self.tun.start(
            profile_id,
            profile_revision,
            loopback_port,
            bypass_ips,
            route_mode,
        )
    }

    fn stop_whole_device_tun(&self, owner: Owner) -> NetworkHelperReplyV2 {
        if !self.verify_owner(owner) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::IncarnationRejected,
                "unauthorized peer",
            );
        }
        // Fail-safe teardown is allowed for the authorized owner even if the daemon exited.
        self.tun.stop()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        actions::dispatch_v2,
        adapters::host_attestation::ns_identity,
        models::{Ipv4RouteTarget, SelectedProviderPlan},
    };
    use roxiproxy_core::providers::models::{
        DaemonAdmissionTranscript, DaemonIncarnationChallenge, DaemonIncarnationHandle,
        DaemonIncarnationSecret, sign_daemon_admission,
    };
    use roxiproxy_ipc::{
        adapters::{read_frame, write_frame},
        dto::{
            DaemonAdmissionProofDto, NETWORK_HELPER_VERSION_V2, NetworkHelperMethodV2,
            NetworkHelperRequestV2, NetworkHelperResponseV2, ProviderBridgeBindingV2Dto,
        },
    };
    use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
    use std::{
        fs::File,
        net::Ipv4Addr,
        os::unix::fs::{MetadataExt, PermissionsExt},
        process::Command,
        time::Duration,
    };
    use tokio::net::UnixStream;

    const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const DIGEST_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const DIGEST_D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    struct StaticVethResolver {
        plan: SelectedProviderPlan,
    }

    impl V2RoutePlanResolver for StaticVethResolver {
        fn resolve_route_plan(
            &self,
            _binding: &ProviderBridgeBindingV2Dto,
            _route_spec_digest: &str,
        ) -> Result<SelectedProviderPlan, NetworkHelperRefusalCode> {
            Ok(self.plan.clone())
        }

        fn prepare_namespace_link(
            &self,
            _key: RouteKey,
            net_file: &File,
            binding: &ProviderBridgeBindingV2Dto,
        ) -> Result<(), NetworkHelperRefusalCode> {
            use std::os::fd::AsRawFd;
            let net_arg = format!(
                "--net=/proc/{}/fd/{}",
                std::process::id(),
                net_file.as_raw_fd()
            );
            let script = format!(
                "ip link set lo up && ip link add {} type dummy && ip link set {} up && ip addr add 198.18.11.1/24 dev {}",
                binding.egress_ifname, binding.egress_ifname, binding.egress_ifname
            );
            let status = Command::new("/usr/bin/nsenter")
                .args([&net_arg, "--", "/usr/bin/sh", "-euc", &script])
                .status()
                .map_err(|_| NetworkHelperRefusalCode::AnchorInvalid)?;
            if !status.success() {
                return Err(NetworkHelperRefusalCode::AnchorInvalid);
            }
            Ok(())
        }
    }

    fn acquire_lock(runtime: &Path) -> (File, (u64, u64)) {
        let lock_path = runtime.join("daemon.lock");
        let fd = open(
            &lock_path,
            OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .unwrap();
        let file = File::from(fd);
        flock(&file, FlockOperation::NonBlockingLockExclusive).unwrap();
        let m = file.metadata().unwrap();
        (file, (m.dev(), m.ino()))
    }

    fn sign_proof(
        handle: &DaemonIncarnationHandle,
        slot: u64,
        generation: u64,
    ) -> DaemonAdmissionProofDto {
        let meta = handle.metadata();
        let ch = DaemonIncarnationChallenge::generate(slot, generation).unwrap();
        let tx = DaemonAdmissionTranscript {
            boot_id: meta.boot_id,
            slot,
            generation,
            application_id: "org.example.App".to_owned(),
            application_revision: 1,
            group_id: Some("group-1".to_owned()),
            group_revision: Some(2),
            profile_id: "prof-1".to_owned(),
            profile_revision: 3,
            identity_review_digest: DIGEST_A.to_owned(),
            instance_fingerprint: DIGEST_B.to_owned(),
            expanded_argv_digest: DIGEST_D.to_owned(),
            real_executable_path: meta.executable_path.clone(),
            real_executable_stamp: meta.executable_stamp.clone(),
            bridge_digest: DIGEST_C.to_owned(),
        };
        let p = sign_daemon_admission(handle.secret(), meta.incarnation_id, &ch, &tx).unwrap();
        DaemonAdmissionProofDto {
            incarnation_id_hex: hex::encode(p.incarnation_id),
            challenge_nonce_hex: hex::encode(p.challenge_nonce),
            tag_hex: hex::encode(p.tag),
            boot_id_hex: hex::encode(meta.boot_id),
            application_id: tx.application_id,
            application_revision: tx.application_revision,
            group_id: tx.group_id,
            group_revision: tx.group_revision,
            profile_id: tx.profile_id,
            profile_revision: tx.profile_revision,
            identity_review_digest: tx.identity_review_digest,
            instance_fingerprint: tx.instance_fingerprint,
            expanded_argv_digest: tx.expanded_argv_digest,
            real_executable_path: tx.real_executable_path.to_string_lossy().into_owned(),
            real_executable_stamp: tx.real_executable_stamp,
            bridge_digest: tx.bridge_digest,
        }
    }

    #[test]
    fn constructors_refuse_unauthorized_context_without_writes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let state_dir = root.join("state");
        let runtime_dir = root.join("runtime");
        for d in [&state_dir, &runtime_dir] {
            fs::create_dir(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let (_lock, lock_id) = acquire_lock(&runtime_dir);
        let euid = rustix::process::geteuid().as_raw();
        let effective = if euid == 0 { Some(1000) } else { None };
        let fixture = euid == 0;
        let allowed_uid = effective.unwrap_or(euid);
        let handle =
            DaemonIncarnationHandle::publish_for_current_process(&runtime_dir, lock_id, effective)
                .unwrap();
        let secret = DaemonIncarnationSecret::from_bytes(*handle.secret().as_bytes()).unwrap();
        let self_exe = fs::canonicalize("/proc/self/exe").unwrap();
        let verifier = Arc::new(
            DaemonIncarnationVerifier::new(
                &runtime_dir,
                &self_exe,
                handle.metadata().clone(),
                secret,
                allowed_uid,
                fixture,
            )
            .unwrap(),
        );
        let resolver = Arc::new(StaticVethResolver {
            plan: SelectedProviderPlan {
                egress_ifname: "rp_v2sel".to_owned(),
                ipv4: Some(Ipv4RouteTarget {
                    destination: Ipv4Addr::new(198, 18, 100, 2),
                    prefix_len: 32,
                    gateway: None,
                    source: None,
                }),
                ipv6: None,
            },
        });
        assert!(
            AnchoredV2Controller::new_host(
                &state_dir,
                allowed_uid,
                verifier.clone(),
                resolver.clone()
            )
            .is_err()
        );
        assert!(
            AnchoredV2Controller::new_fixture(&state_dir, allowed_uid, verifier, resolver).is_err()
        );
        assert!(!state_dir.join("provisioning").exists());
        assert!(!state_dir.join("ownership.json").exists());
    }

    #[tokio::test]
    #[ignore = "requires isolated mapped user/network/mount namespace and delegated cgroup v2 scope"]
    async fn actual_v2_controller_full_kernel_lifecycle_and_daemon_degradation() {
        crate::actions::native_fixture_launcher::check_fixture_context().unwrap();
        let parent_uid = mapped_parent_uid().unwrap();
        let root_dir = tempfile::tempdir().unwrap();
        let root = root_dir.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let state_dir = root.join("state");
        let runtime_dir = root.join("runtime");
        for d in [&state_dir, &runtime_dir] {
            fs::create_dir(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let (lock_file, lock_id) = acquire_lock(&runtime_dir);
        let handle = DaemonIncarnationHandle::publish_for_current_process(
            &runtime_dir,
            lock_id,
            Some(parent_uid),
        )
        .unwrap();
        let secret = DaemonIncarnationSecret::from_bytes(*handle.secret().as_bytes()).unwrap();
        let self_exe = fs::canonicalize("/proc/self/exe").unwrap();
        let verifier = Arc::new(
            DaemonIncarnationVerifier::new(
                &runtime_dir,
                &self_exe,
                handle.metadata().clone(),
                secret,
                parent_uid,
                true,
            )
            .unwrap(),
        );
        let plan = SelectedProviderPlan {
            egress_ifname: "rp_v2sel".to_owned(),
            ipv4: Some(Ipv4RouteTarget {
                destination: Ipv4Addr::new(198, 18, 100, 2),
                prefix_len: 32,
                gateway: Some(Ipv4Addr::new(198, 18, 11, 2)),
                source: Some(Ipv4Addr::new(198, 18, 11, 1)),
            }),
            ipv6: None,
        };
        let resolver = Arc::new(StaticVethResolver { plan });
        let controller =
            AnchoredV2Controller::new_fixture(&state_dir, parent_uid, verifier, resolver).unwrap();

        let ctrl = &controller;
        let send = |req: NetworkHelperRequestV2| async move {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            write_frame(&mut client, &req, Duration::from_secs(4))
                .await
                .unwrap();
            // Inside `--user --map-root-user`, SO_PEERCRED reports uid 0 (mapped host parent_uid).
            let cred = server.peer_cred().unwrap();
            assert_eq!(cred.uid(), 0);
            let owner = Owner::authenticate(
                parent_uid,
                cred.pid().and_then(|p| u32::try_from(p).ok()),
                parent_uid,
            )
            .unwrap();
            let decoded: NetworkHelperRequestV2 = read_frame(&mut server, Duration::from_secs(4))
                .await
                .unwrap();
            let response = dispatch_v2(owner, decoded, ctrl);
            write_frame(&mut server, &response, Duration::from_secs(4))
                .await
                .unwrap();
            let resp: NetworkHelperResponseV2 = read_frame(&mut client, Duration::from_secs(4))
                .await
                .unwrap();
            assert_eq!(resp.id, req.id);
            resp.reply
        };

        // Sanity check outer ns identity didn't get corrupted.
        let _ = ns_identity(Path::new("/proc/self/ns/net")).unwrap();

        // 1. Provision quarantined anchored namespace.
        let stamp = handle.metadata().executable_stamp.clone();
        let p1 = sign_proof(&handle, 71, 1);
        let lease_id = match send(NetworkHelperRequestV2 {
            version: NETWORK_HELPER_VERSION_V2,
            id: 1,
            body: NetworkHelperMethodV2::ProvisionAnchoredScope {
                slot: 71,
                generation: 1,
                review_digest: DIGEST_A.to_owned(),
                consent: true,
                daemon_admission_proof: p1.clone(),
                reviewed_executable_stamp: stamp.clone(),
                argv_digest: DIGEST_D.to_owned(),
            },
        })
        .await
        {
            NetworkHelperReplyV2::Quarantined {
                lease_id, revision, ..
            } => {
                assert_eq!(revision, 1);
                lease_id
            }
            other => panic!("expected Quarantined, got {other:?}"),
        };

        // Replay must fail closed.
        assert!(matches!(
            send(NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 2,
                body: NetworkHelperMethodV2::ProvisionAnchoredScope {
                    slot: 71,
                    generation: 1,
                    review_digest: DIGEST_A.to_owned(),
                    consent: true,
                    daemon_admission_proof: p1,
                    reviewed_executable_stamp: stamp,
                    argv_digest: DIGEST_D.to_owned(),
                },
            })
            .await,
            NetworkHelperReplyV2::Refused {
                code: NetworkHelperRefusalCode::IncarnationRejected,
                ..
            }
        ));

        // 2. Activate real AnchoredRouteBackend + nftables + ip rule/route.
        let p2 = sign_proof(&handle, 71, 1);
        assert!(matches!(
            send(NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 3,
                body: NetworkHelperMethodV2::ActivateAnchoredRoute {
                    slot: 71,
                    generation: 1,
                    route_spec_digest: DIGEST_B.to_owned(),
                    provider_bridge_binding: ProviderBridgeBindingV2Dto {
                        profile_id: "prof-1".to_owned(),
                        profile_revision: 3,
                        bridge_generation: "bgen-1".to_owned(),
                        egress_ifname: "rp_v2sel".to_owned(),
                        has_ipv4: true,
                        has_ipv6: false,
                        bridge_digest: DIGEST_C.to_owned(),
                    },
                    dns_strategy: DnsStrategyV2::ProviderOnly,
                    consent: true,
                    daemon_admission_proof: p2,
                },
            })
            .await,
            NetworkHelperReplyV2::Activated { revision: 2, .. }
        ));

        // 3. Verify live session reads genuine kernel nft counter.
        assert!(matches!(
            send(NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 4,
                body: NetworkHelperMethodV2::VerifyLiveSession {
                    slot: 71,
                    generation: 1,
                    lease_id: lease_id.clone(),
                    expected_revision: 2,
                },
            })
            .await,
            NetworkHelperReplyV2::Verified {
                revision: 2,
                leak_packets: 0,
                ..
            }
        ));

        // 4. Release while active refused.
        assert!(matches!(
            send(NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 5,
                body: NetworkHelperMethodV2::ReleaseAnchoredScope {
                    slot: 71,
                    generation: 1,
                    lease_id: lease_id.clone(),
                },
            })
            .await,
            NetworkHelperReplyV2::Refused {
                code: NetworkHelperRefusalCode::ScopeOccupied,
                ..
            }
        ));

        // 5. Daemon lock loss degrades verification cleanly.
        drop(lock_file);
        assert!(matches!(
            send(NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 6,
                body: NetworkHelperMethodV2::VerifyLiveSession {
                    slot: 71,
                    generation: 1,
                    lease_id: lease_id.clone(),
                    expected_revision: 2,
                },
            })
            .await,
            NetworkHelperReplyV2::DegradedUnverified {
                code: NetworkHelperRefusalCode::IncarnationRejected,
                ..
            }
        ));

        // 6. Revoke (re-blocks then deletes exact route/table) and release empty scope.
        assert!(matches!(
            send(NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 7,
                body: NetworkHelperMethodV2::RevokeAnchoredRoute {
                    slot: 71,
                    generation: 1,
                    lease_id: lease_id.clone(),
                    reason: RevokeReasonV2::DaemonExited,
                },
            })
            .await,
            NetworkHelperReplyV2::Revoked { .. }
        ));
        assert!(matches!(
            send(NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 8,
                body: NetworkHelperMethodV2::ReleaseAnchoredScope {
                    slot: 71,
                    generation: 1,
                    lease_id,
                },
            })
            .await,
            NetworkHelperReplyV2::Released { .. }
        ));

        let parent = ProvisionedNamespace::fixture_parent().unwrap();
        let scope_dir = parent.join("roxiproxy-71-1.scope");
        assert!(
            !scope_dir.exists(),
            "released scope directory must be removed"
        );
        assert_eq!(
            send(NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 9,
                body: NetworkHelperMethodV2::Status {},
            })
            .await,
            NetworkHelperReplyV2::Status {
                routing_enabled: true,
                mutation_supported: true,
                ipc_version: 2,
                active_sessions: 0,
            }
        );
    }
}
