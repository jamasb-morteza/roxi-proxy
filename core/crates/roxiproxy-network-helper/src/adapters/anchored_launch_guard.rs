//! Attested `LaunchScopeGuard` adapter integrating `RP-05D.01–03`, reviewed executables,
//! exact live daemon incarnation verification, provider bridge binding, and
//! `AnchoredRouteBackend` dual-stack confinement inside an anchored private netns.
use super::{
    anchored_route::AnchoredRouteBackend,
    daemon_incarnation_verifier::DaemonIncarnationVerifier,
    host_attestation::{
        boot_id, identity, mapped_parent_uid, ns_identity, require_host_controller,
        trusted_directory,
    },
    provision_ledger::{ProvisionLedger, private_directory, validate_key},
    provisioned_namespace::{ProvisionedNamespace, scope_empty},
};
use crate::{
    actions::{
        OwnershipJournal, RouteLifecycle, open_anchored_route_lifecycle,
        open_anchored_route_lifecycle_fixture, reconcile_and_release_anchored_route,
        reconcile_and_release_anchored_route_fixture, recover_associated_scope,
        recover_associated_scope_fixture,
    },
    contracts::{
        BackendError, DaemonIncarnationSigner, NamespaceBridgePreparer, ProviderBridgeAttestor,
    },
    dto::{AnchoredLaunchConfigDto, AnchoredRoutePlanDto, CombinedRecoveryRequest},
    models::{
        CONFINED_EXEC_GATE_VERSION, ConfinedExecGatePayload, LAUNCH_ADMISSION_VERSION,
        LaunchAdmissionRecord, Owner, ProviderBridgeBinding, RevisionFence, RouteKey, RouteOwner,
        RouteSpec,
    },
};
use ring::digest::{SHA256, digest};
use roxiproxy_core::providers::{
    actions::verify_scope_guard_policy_snapshot,
    contracts::LaunchScopeGuard,
    errors::ProviderError,
    models::{
        ApplicationMode, ConfinedLaunchSpec, DaemonAdmissionTranscript, GuardReleaseReason,
        InvocationKind, OwnedScopeAnchor, ReviewedExecutable, ScopeGuardLease,
        ScopeGuardStartRequest, pin_regular_executable_file,
    },
};
use rustix::{
    fs::{Mode, OFlags, open},
    process::{Pid, Signal, kill_process},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const ADMISSIONS_DIR: &str = "launch-admissions";
const ADMISSION_LIMIT: u64 = 16 * 1024;
const MAX_SCOPE_SCAN: usize = 1024;
const GATE_WAIT: Duration = Duration::from_secs(4);
const TEARDOWN_WAIT: Duration = Duration::from_secs(2);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchAdmissionEnvelope {
    record: LaunchAdmissionRecord,
    checksum: String,
}

struct ActiveLaunch {
    lease_id: String,
    key: RouteKey,
    spec: RouteSpec,
    scope_path: PathBuf,
    scope_id: (u64, u64),
    net_id: (u64, u64),
    request: ScopeGuardStartRequest,
    pinned_real_exe: ReviewedExecutable,
    admission_record: LaunchAdmissionRecord,
    lifecycle: Option<RouteLifecycle<AnchoredRouteBackend>>,
    launched_root: Option<(u32, u64)>,
}

struct GuardRuntime {
    next_generation: u64,
    active: Option<ActiveLaunch>,
}

pub struct AnchoredLaunchScopeGuard {
    state_dir: PathBuf,
    app_data_dir: PathBuf,
    allowed_uid: u32,
    slot: u64,
    fixture: bool,
    gate_binary: ReviewedExecutable,
    bridge_binding: ProviderBridgeBinding,
    daemon_verifier: Arc<DaemonIncarnationVerifier>,
    daemon_signer: Arc<dyn DaemonIncarnationSigner>,
    bridge_attestor: Arc<dyn ProviderBridgeAttestor>,
    bridge_preparer: Arc<dyn NamespaceBridgePreparer>,
    runtime: Mutex<GuardRuntime>,
}

impl AnchoredLaunchScopeGuard {
    pub fn new_host(
        config: AnchoredLaunchConfigDto,
        daemon_verifier: Arc<DaemonIncarnationVerifier>,
        daemon_signer: Arc<dyn DaemonIncarnationSigner>,
        bridge_attestor: Arc<dyn ProviderBridgeAttestor>,
        bridge_preparer: Arc<dyn NamespaceBridgePreparer>,
    ) -> Result<Self, BackendError> {
        Self::new_inner(
            config,
            daemon_verifier,
            daemon_signer,
            bridge_attestor,
            bridge_preparer,
            false,
        )
    }

    pub fn new_fixture(
        config: AnchoredLaunchConfigDto,
        daemon_verifier: Arc<DaemonIncarnationVerifier>,
        daemon_signer: Arc<dyn DaemonIncarnationSigner>,
        bridge_attestor: Arc<dyn ProviderBridgeAttestor>,
        bridge_preparer: Arc<dyn NamespaceBridgePreparer>,
    ) -> Result<Self, BackendError> {
        Self::new_inner(
            config,
            daemon_verifier,
            daemon_signer,
            bridge_attestor,
            bridge_preparer,
            true,
        )
    }

    fn new_inner(
        config: AnchoredLaunchConfigDto,
        daemon_verifier: Arc<DaemonIncarnationVerifier>,
        daemon_signer: Arc<dyn DaemonIncarnationSigner>,
        bridge_attestor: Arc<dyn ProviderBridgeAttestor>,
        bridge_preparer: Arc<dyn NamespaceBridgePreparer>,
        fixture: bool,
    ) -> Result<Self, BackendError> {
        if config.allowed_uid == 0
            || config.allowed_uid == u32::MAX
            || config.slot == 0
            || config.starting_generation == 0
            || !config.state_dir.is_absolute()
            || !config.app_data_dir.is_absolute()
            || !config.daemon_runtime_dir.is_absolute()
            || !config.gate_binary.is_absolute()
        {
            return Err(BackendError);
        }
        if fixture {
            crate::actions::native_fixture_launcher::check_fixture_context()?;
            private_directory(&config.state_dir)?;
            if config.allowed_uid != mapped_parent_uid()? {
                return Err(BackendError);
            }
        } else {
            require_host_controller()?;
            trusted_directory(&config.state_dir)?;
        }

        let state_dir = fs::canonicalize(&config.state_dir).map_err(|_| BackendError)?;
        if state_dir != config.state_dir {
            return Err(BackendError);
        }
        let app_data_dir = fs::canonicalize(&config.app_data_dir).map_err(|_| BackendError)?;
        if app_data_dir != config.app_data_dir {
            return Err(BackendError);
        }

        let expected_owner = if fixture { 0 } else { config.allowed_uid };
        let gate_binary =
            ReviewedExecutable::capture_for_owner(&config.gate_binary, expected_owner, None)
                .map_err(|_| BackendError)?;
        let bridge_binding = ProviderBridgeBinding::try_from(config.bridge)?;
        daemon_verifier.verify_live_incarnation()?;
        if daemon_verifier.expected_metadata().uid != config.allowed_uid {
            return Err(BackendError);
        }

        // Fence monotonic generation against any prior-boot or released history in ledger & journal.
        let mut min_gen = config.starting_generation;
        {
            let ledger = ProvisionLedger::open(&state_dir)?;
            ledger.retire_prior_boots()?;
            ledger.require_clear()?;
            for rec in ledger.records()? {
                if rec.key.slot == config.slot {
                    min_gen = min_gen.max(rec.key.generation.checked_add(1).ok_or(BackendError)?);
                }
            }
            let journal = OwnershipJournal::open(&state_dir).map_err(|_| BackendError)?;
            if let Some(high) = journal.slot_generation(config.slot) {
                min_gen = min_gen.max(high.checked_add(1).ok_or(BackendError)?);
            }
        }

        Ok(Self {
            state_dir,
            app_data_dir,
            allowed_uid: config.allowed_uid,
            slot: config.slot,
            fixture,
            gate_binary,
            bridge_binding,
            daemon_verifier,
            daemon_signer,
            bridge_attestor,
            bridge_preparer,
            runtime: Mutex::new(GuardRuntime {
                next_generation: min_gen,
                active: None,
            }),
        })
    }

    fn expected_owner_uid(&self) -> u32 {
        if self.fixture { 0 } else { self.allowed_uid }
    }

    fn verify_context(&self) -> Result<(), BackendError> {
        let _ = boot_id()?;
        if self.fixture {
            crate::actions::native_fixture_launcher::check_fixture_context()?;
            private_directory(&self.state_dir)?;
            if self.allowed_uid != mapped_parent_uid()? {
                return Err(BackendError);
            }
        } else {
            require_host_controller()?;
            trusted_directory(&self.state_dir)?;
        }
        Ok(())
    }

    fn verify_request_policy(&self, request: &ScopeGuardStartRequest) -> Result<(), ProviderError> {
        if matches!(
            request.effective_mode,
            ApplicationMode::Direct | ApplicationMode::NetworkProxy | ApplicationMode::WholeDevice
        ) || request.explicit_direct_confirmed
        {
            return Err(ProviderError::UnsupportedOperation);
        }
        if !matches!(
            request.invocation_kind,
            InvocationKind::DirectElf | InvocationKind::InterpreterWithPayload
        ) {
            return Err(ProviderError::UnsupportedOperation);
        }
        if request.profile_id.as_ref() != Some(&self.bridge_binding.profile_id)
            || request.profile_revision != Some(self.bridge_binding.profile_revision)
        {
            return Err(ProviderError::Conflict);
        }
        if request.identity_review_digest.is_empty()
            || request.instance_fingerprint.is_empty()
            || request.expanded_argv_digest.is_empty()
            || !request.real_executable_path.is_absolute()
        {
            return Err(ProviderError::InvalidField("reviewed_executable"));
        }
        verify_scope_guard_policy_snapshot(&self.app_data_dir, self.expected_owner_uid(), request)
    }

    fn verify_active_invariants(
        &self,
        active: &ActiveLaunch,
        lease: &ScopeGuardLease,
    ) -> Result<(), ProviderError> {
        if !lease.guard_active
            || active.lease_id != lease.lease_id
            || active.key.generation != lease.generation
        {
            return Err(ProviderError::Conflict);
        }
        self.verify_context().map_err(|_| ProviderError::Storage)?;
        self.gate_binary.verify()?;
        active.pinned_real_exe.verify()?;
        let expected_owner = self.expected_owner_uid();
        if active.request.invocation_kind == InvocationKind::InterpreterWithPayload
            && let (Some(p_path), Some(p_stamp)) = (
                &active.request.interpreter_payload_path,
                &active.request.interpreter_payload_stamp,
            )
        {
            pin_regular_executable_file(p_path, expected_owner, p_stamp)?;
        }
        verify_scope_guard_policy_snapshot(
            &self.app_data_dir,
            self.expected_owner_uid(),
            &active.request,
        )?;
        self.daemon_verifier
            .verify_live_incarnation()
            .map_err(|_| ProviderError::Conflict)?;
        let bridge_receipt = self
            .bridge_attestor
            .verify_bridge_ready(&active.request, &self.bridge_binding)
            .map_err(|_| ProviderError::Conflict)?;
        let expected_digest = self
            .bridge_binding
            .digest()
            .map_err(|_| ProviderError::Conflict)?;
        if bridge_receipt.profile_id != self.bridge_binding.profile_id.as_str()
            || bridge_receipt.profile_revision != self.bridge_binding.profile_revision
            || bridge_receipt.bridge_generation != self.bridge_binding.bridge_generation
            || bridge_receipt.bridge_digest != expected_digest
        {
            return Err(ProviderError::Conflict);
        }
        let lifecycle = active.lifecycle.as_ref().ok_or(ProviderError::Conflict)?;
        let scope_dir = lifecycle
            .backend()
            .verify_active_slot(&active.spec)
            .map_err(|_| ProviderError::Conflict)?;
        if scope_dir != active.scope_path
            || identity(&File::open(&scope_dir).map_err(|_| ProviderError::Conflict)?)
                .map_err(|_| ProviderError::Conflict)?
                != active.scope_id
        {
            return Err(ProviderError::Conflict);
        }
        load_and_verify_launch_admission(
            &self.state_dir,
            active.key,
            &active.admission_record,
            expected_owner,
        )
        .map_err(|_| ProviderError::Conflict)?;
        Ok(())
    }

    fn cleanup_failed_route(&self, key: RouteKey) {
        let _ = if self.fixture {
            reconcile_and_release_anchored_route_fixture(&self.state_dir, self.allowed_uid, key)
        } else {
            reconcile_and_release_anchored_route(&self.state_dir, self.allowed_uid, key)
        };
        let _ = remove_launch_admission(&self.state_dir, key);
    }

    fn terminate_owned_descendants(&self, active: &ActiveLaunch, root_pid: u32, root_start: u64) {
        let deadline = Instant::now() + TEARDOWN_WAIT;
        loop {
            if scope_empty(&active.scope_path).is_ok_and(|empty| empty) {
                return;
            }
            if let Ok(raw) = fs::read_to_string(active.scope_path.join("cgroup.procs")) {
                let mut pids = Vec::new();
                for line in raw.lines().take(MAX_SCOPE_SCAN) {
                    if let Ok(pid) = line.trim().parse::<u32>() {
                        pids.push(pid);
                    }
                }
                let parents: HashMap<u32, u32> = pids
                    .iter()
                    .filter_map(|&pid| read_proc_ppid(pid).map(|ppid| (pid, ppid)))
                    .collect();
                // Kill non-root descendants first while root_pid is still live so
                // sub-processes are not reparented to PID 1 before identification.
                let mut found_non_root_descendant = false;
                for &pid in &pids {
                    if pid != root_pid
                        && descends_from(pid, root_pid, &parents)
                        && let Some(p) = Pid::from_raw(pid as i32)
                    {
                        found_non_root_descendant = true;
                        let _ = kill_process(p, Signal::KILL);
                    }
                }
                if !found_non_root_descendant
                    && read_proc_start_ticks(root_pid) == Ok(root_start)
                    && let Some(pid) = Pid::from_raw(root_pid as i32)
                {
                    let _ = kill_process(pid, Signal::KILL);
                }
            } else if read_proc_start_ticks(root_pid) == Ok(root_start)
                && let Some(pid) = Pid::from_raw(root_pid as i32)
            {
                let _ = kill_process(pid, Signal::KILL);
            }
            if scope_empty(&active.scope_path).is_ok_and(|empty| empty)
                || Instant::now() >= deadline
            {
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }
    }
}

impl LaunchScopeGuard for AnchoredLaunchScopeGuard {
    fn start_scope_and_guard(
        &self,
        request: &ScopeGuardStartRequest,
    ) -> Result<ScopeGuardLease, ProviderError> {
        let mut guard = self.runtime.lock().map_err(|_| ProviderError::Busy)?;
        if guard.active.is_some() {
            return Err(ProviderError::Busy);
        }
        self.verify_context().map_err(|_| ProviderError::Storage)?;
        self.gate_binary.verify()?;
        self.verify_request_policy(request)?;

        let expected_owner = self.expected_owner_uid();
        let pinned_real_exe = ReviewedExecutable::capture_for_owner(
            &request.real_executable_path,
            expected_owner,
            Some(&request.real_executable_stamp),
        )?;
        if request.invocation_kind == InvocationKind::InterpreterWithPayload
            && let (Some(p_path), Some(p_stamp)) = (
                &request.interpreter_payload_path,
                &request.interpreter_payload_stamp,
            )
        {
            pin_regular_executable_file(p_path, expected_owner, p_stamp)?;
        }

        let bridge_digest = self
            .bridge_binding
            .digest()
            .map_err(|_| ProviderError::Conflict)?;
        let bridge_receipt = self
            .bridge_attestor
            .verify_bridge_ready(request, &self.bridge_binding)
            .map_err(|_| ProviderError::Conflict)?;
        if bridge_receipt.profile_id != self.bridge_binding.profile_id.as_str()
            || bridge_receipt.profile_revision != self.bridge_binding.profile_revision
            || bridge_receipt.bridge_generation != self.bridge_binding.bridge_generation
            || bridge_receipt.bridge_digest != bridge_digest
        {
            return Err(ProviderError::Conflict);
        }

        let key = RouteKey {
            slot: self.slot,
            generation: guard.next_generation,
        };
        let boot = boot_id().map_err(|_| ProviderError::Storage)?;
        let transcript = DaemonAdmissionTranscript {
            boot_id: boot,
            slot: key.slot,
            generation: key.generation,
            application_id: request.application_id.as_str().to_owned(),
            application_revision: request.application_revision,
            group_id: request.group_id.clone(),
            group_revision: request.group_revision,
            profile_id: self.bridge_binding.profile_id.as_str().to_owned(),
            profile_revision: self.bridge_binding.profile_revision,
            identity_review_digest: request.identity_review_digest.clone(),
            instance_fingerprint: request.instance_fingerprint.clone(),
            expanded_argv_digest: request.expanded_argv_digest.clone(),
            real_executable_path: request.real_executable_path.clone(),
            real_executable_stamp: request.real_executable_stamp.clone(),
            bridge_digest: bridge_digest.clone(),
        };

        let (challenge, proof) = self
            .daemon_verifier
            .authenticate_admission(key.slot, key.generation, &transcript, &*self.daemon_signer)
            .map_err(|_| ProviderError::Conflict)?;

        pinned_real_exe.verify()?;
        verify_scope_guard_policy_snapshot(&self.app_data_dir, self.expected_owner_uid(), request)?;

        let mut provisioned = if self.fixture {
            ProvisionedNamespace::provision_anchored_fixture(&self.state_dir, key)
        } else {
            ProvisionedNamespace::provision(&self.state_dir, key)
        }
        .map_err(|_| ProviderError::Storage)?;

        if self
            .bridge_preparer
            .prepare_namespace_bridge(key, provisioned.network_file(), &self.bridge_binding)
            .is_err()
        {
            let _ = provisioned.release();
            return Err(ProviderError::Conflict);
        }

        let record = provisioned.record();
        let (Some(scope_id), Some(net_id)) = (record.scope, record.network) else {
            let _ = provisioned.release();
            return Err(ProviderError::Storage);
        };
        let keeper_pid = provisioned.keeper_pid();
        let Ok(keeper_start_ticks) = read_proc_start_ticks(keeper_pid) else {
            let _ = provisioned.release();
            return Err(ProviderError::Storage);
        };
        let Ok(user_id) = ns_identity(&PathBuf::from(format!("/proc/{keeper_pid}/ns/user"))) else {
            let _ = provisioned.release();
            return Err(ProviderError::Storage);
        };
        let spec = RouteSpec {
            key,
            owner: RouteOwner {
                peer: Owner {
                    uid: self.allowed_uid,
                    pid: keeper_pid,
                },
                start_ticks: keeper_start_ticks,
                scope_device: scope_id.0,
                scope_inode: scope_id.1,
                net_device: net_id.0,
                net_inode: net_id.1,
                user_device: user_id.0,
                user_inode: user_id.1,
                boot_id: record.boot_id,
            },
            revisions: RevisionFence {
                application: request.application_revision,
                group: request.group_revision,
                profile: self.bridge_binding.profile_revision,
            },
        };

        if provisioned.associate_route(spec, self.allowed_uid).is_err() {
            let _ = provisioned.release();
            return Err(ProviderError::Conflict);
        }
        let scope_path = provisioned.scope_path_ref().to_path_buf();
        if provisioned.into_route_handover().is_err() {
            let req = CombinedRecoveryRequest {
                key,
                allowed_uid: self.allowed_uid,
            };
            let _ = if self.fixture {
                recover_associated_scope_fixture(&self.state_dir, req)
            } else {
                recover_associated_scope(&self.state_dir, req)
            };
            return Err(ProviderError::Conflict);
        }

        let plan_dto = AnchoredRoutePlanDto::from(&self.bridge_binding.route_plan);
        let mut lifecycle = if self.fixture {
            open_anchored_route_lifecycle_fixture(
                &self.state_dir,
                self.allowed_uid,
                Some((spec, plan_dto)),
            )
        } else {
            open_anchored_route_lifecycle(&self.state_dir, self.allowed_uid, Some((spec, plan_dto)))
        }
        .map_err(|_| {
            self.cleanup_failed_route(key);
            ProviderError::Conflict
        })?;

        let now = Instant::now();
        let admission = match lifecycle.admit(spec, spec.owner, spec.revisions, true, now) {
            Ok(a) => a,
            Err(_) => {
                drop(lifecycle);
                self.cleanup_failed_route(key);
                return Err(ProviderError::Conflict);
            }
        };
        if lifecycle
            .apply(admission, spec.owner, spec.revisions, now)
            .is_err()
        {
            drop(lifecycle);
            self.cleanup_failed_route(key);
            return Err(ProviderError::Conflict);
        }

        let daemon_meta = self.daemon_verifier.expected_metadata();
        let admission_record = LaunchAdmissionRecord {
            version: LAUNCH_ADMISSION_VERSION,
            route_spec: spec,
            daemon_incarnation_id_hex: hex::encode(daemon_meta.incarnation_id),
            daemon_pid: daemon_meta.pid,
            daemon_start_ticks: daemon_meta.start_ticks,
            daemon_executable_stamp: daemon_meta.executable_stamp.clone(),
            application_id: request.application_id.as_str().to_owned(),
            application_revision: request.application_revision,
            group_id: request.group_id.clone(),
            group_revision: request.group_revision,
            profile_id: self.bridge_binding.profile_id.as_str().to_owned(),
            profile_revision: self.bridge_binding.profile_revision,
            identity_review_digest: request.identity_review_digest.clone(),
            instance_fingerprint: request.instance_fingerprint.clone(),
            expanded_argv_digest: request.expanded_argv_digest.clone(),
            invocation_kind: request.invocation_kind,
            real_executable_path: request.real_executable_path.clone(),
            real_executable_stamp: request.real_executable_stamp.clone(),
            bridge_generation: self.bridge_binding.bridge_generation.clone(),
            bridge_digest,
            egress_ifname: self.bridge_binding.route_plan.egress_ifname.clone(),
            challenge_nonce_hex: hex::encode(challenge.nonce),
            proof_tag_hex: hex::encode(proof.tag),
        };
        if save_launch_admission(&self.state_dir, &admission_record, expected_owner).is_err() {
            let _ = lifecycle.revoke(spec, spec.owner);
            let _ = lifecycle.release(spec, spec.owner);
            drop(lifecycle);
            self.cleanup_failed_route(key);
            return Err(ProviderError::Storage);
        }

        guard.next_generation = guard
            .next_generation
            .checked_add(1)
            .ok_or(ProviderError::Capacity)?;
        let lease_id = format!("anchored-{}-{}", key.slot, key.generation);
        let rel_cgroup = scope_path
            .strip_prefix("/sys/fs/cgroup")
            .map(|p| format!("/{}", p.display()))
            .map_err(|_| ProviderError::Storage)?;
        guard.active = Some(ActiveLaunch {
            lease_id: lease_id.clone(),
            key,
            spec,
            scope_path,
            scope_id,
            net_id,
            request: request.clone(),
            pinned_real_exe,
            admission_record,
            lifecycle: Some(lifecycle),
            launched_root: None,
        });

        Ok(ScopeGuardLease {
            lease_id,
            generation: key.generation,
            scope_anchor: Some(OwnedScopeAnchor::DedicatedCgroupV2 {
                cgroup_path: rel_cgroup,
                cgroup_device: scope_id.0,
                cgroup_inode: scope_id.1,
                expected_root_pid: None,
            }),
            proxy_overlay: self.bridge_binding.proxy_overlay.clone(),
            guard_active: true,
        })
    }

    fn verify_guard_active(&self, lease: &ScopeGuardLease) -> Result<(), ProviderError> {
        let guard = self.runtime.lock().map_err(|_| ProviderError::Busy)?;
        let active = guard.active.as_ref().ok_or(ProviderError::Conflict)?;
        self.verify_active_invariants(active, lease)
    }

    fn spawn_confined(
        &self,
        lease: &ScopeGuardLease,
        spec: &ConfinedLaunchSpec,
    ) -> Result<Child, ProviderError> {
        let mut guard = self.runtime.lock().map_err(|_| ProviderError::Busy)?;
        let active = guard.active.as_mut().ok_or(ProviderError::Conflict)?;
        if active.launched_root.is_some() {
            return Err(ProviderError::Busy);
        }
        self.verify_active_invariants(active, lease)?;

        let expected_owner = self.expected_owner_uid();
        let Some(ref launch_program_stamp) = spec.launch_program_stamp else {
            return Err(ProviderError::InvalidField("reviewed_executable"));
        };
        if !spec.program.is_absolute()
            || spec.real_executable_path != active.request.real_executable_path
            || spec.real_executable_stamp != active.request.real_executable_stamp
            || spec.invocation_kind != active.request.invocation_kind
            || spec.expanded_argv_digest != active.request.expanded_argv_digest
        {
            return Err(ProviderError::Conflict);
        }
        match spec.invocation_kind {
            InvocationKind::DirectElf => {
                if spec.program != spec.real_executable_path
                    || launch_program_stamp != &spec.real_executable_stamp
                {
                    return Err(ProviderError::Conflict);
                }
            }
            InvocationKind::InterpreterWithPayload => {
                pin_regular_executable_file(&spec.program, expected_owner, launch_program_stamp)?;
            }
            _ => return Err(ProviderError::UnsupportedOperation),
        }

        let (scope, scope_dir) = {
            let lifecycle = active.lifecycle.as_ref().ok_or(ProviderError::Conflict)?;
            lifecycle
                .backend()
                .open_active_scope(&active.spec)
                .map_err(|_| ProviderError::Conflict)?
        };
        if scope_dir != active.scope_path
            || identity(&File::open(&scope_dir).map_err(|_| ProviderError::Conflict)?)
                .map_err(|_| ProviderError::Conflict)?
                != active.scope_id
        {
            return Err(ProviderError::Conflict);
        }
        let net_target = format!(
            "--net=/proc/{}/fd/{}",
            std::process::id(),
            scope.network.file.as_raw_fd()
        );
        let gate_path = self.gate_binary.path().to_path_buf();

        let mut command = Command::new("/usr/bin/nsenter");
        command
            .args([
                &net_target,
                "--",
                "/usr/bin/setpriv",
                "--pdeathsig",
                "KILL",
                "--bounding-set=-all",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--no-new-privs",
                "--",
            ])
            .arg(&gate_path)
            .arg("--confined-exec-gate")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut child = command.spawn().map_err(|_| ProviderError::Storage)?;
        let pid = child.id();

        let mut wait_gate_ready = || -> Result<(), ProviderError> {
            let deadline = Instant::now() + GATE_WAIT;
            loop {
                if child
                    .try_wait()
                    .map_err(|_| ProviderError::Storage)?
                    .is_some()
                    || Instant::now() >= deadline
                {
                    return Err(ProviderError::Conflict);
                }
                let net_ok = ns_identity(&PathBuf::from(format!("/proc/{pid}/ns/net")))
                    .is_ok_and(|id| id == active.net_id);
                let privs_ok = proc_status_dropped(pid);
                let exe_ok = self.gate_binary.matches_process_image(pid).is_ok();
                if net_ok && privs_ok && exe_ok {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(2));
            }
        };

        if let Err(err) = wait_gate_ready() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }

        if fs::write(active.scope_path.join("cgroup.procs"), pid.to_string()).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ProviderError::Conflict);
        }
        let expected_rel = active
            .scope_path
            .strip_prefix("/sys/fs/cgroup")
            .map_err(|_| ProviderError::Storage)?;
        let expected_cgroup = format!("0::/{}", expected_rel.display());
        if fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .ok()
            .is_none_or(|c| c.trim() != expected_cgroup)
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ProviderError::Conflict);
        }

        if let Err(err) = self.verify_active_invariants(active, lease) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        drop(scope);

        let payload = ConfinedExecGatePayload {
            schema_version: CONFINED_EXEC_GATE_VERSION,
            program: spec.program.clone(),
            args: spec.args.clone(),
            env: spec.env.clone(),
            working_directory: spec.working_directory.clone(),
            real_executable_path: spec.real_executable_path.clone(),
            real_executable_stamp: spec.real_executable_stamp.clone(),
            launch_program_stamp: launch_program_stamp.clone(),
            invocation_kind: spec.invocation_kind,
            expected_owner_uid: expected_owner,
        };
        let encoded = serde_json::to_vec(&payload).map_err(|_| ProviderError::Storage)?;
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ProviderError::Storage);
        };
        if stdin.write_all(&encoded).is_err() || stdin.flush().is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ProviderError::Storage);
        }
        drop(stdin);

        let deadline = Instant::now() + GATE_WAIT;
        loop {
            if child
                .try_wait()
                .map_err(|_| ProviderError::Storage)?
                .is_some()
                || Instant::now() >= deadline
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ProviderError::Conflict);
            }
            if active.pinned_real_exe.matches_process_image(pid).is_ok()
                && ns_identity(&PathBuf::from(format!("/proc/{pid}/ns/net")))
                    .is_ok_and(|id| id == active.net_id)
                && proc_status_dropped(pid)
                && fs::read_to_string(format!("/proc/{pid}/cgroup"))
                    .ok()
                    .is_some_and(|c| c.trim() == expected_cgroup)
            {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        let Ok(start_ticks) = read_proc_start_ticks(pid) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ProviderError::Conflict);
        };
        active.launched_root = Some((pid, start_ticks));
        Ok(child)
    }

    fn attest_launched_process(
        &self,
        lease: &ScopeGuardLease,
        pid: u32,
        start_ticks: u64,
        spec: &ConfinedLaunchSpec,
    ) -> Result<(), ProviderError> {
        let guard = self.runtime.lock().map_err(|_| ProviderError::Busy)?;
        let active = guard.active.as_ref().ok_or(ProviderError::Conflict)?;
        self.verify_active_invariants(active, lease)?;
        if active.launched_root != Some((pid, start_ticks)) {
            return Err(ProviderError::Conflict);
        }
        if read_proc_start_ticks(pid).map_err(|_| ProviderError::Conflict)? != start_ticks {
            return Err(ProviderError::Conflict);
        }
        let expected_rel = active
            .scope_path
            .strip_prefix("/sys/fs/cgroup")
            .map_err(|_| ProviderError::Storage)?;
        let expected_cgroup = format!("0::/{}", expected_rel.display());
        if fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .ok()
            .is_none_or(|c| c.trim() != expected_cgroup)
            || ns_identity(&PathBuf::from(format!("/proc/{pid}/ns/net")))
                .ok()
                .is_none_or(|id| id != active.net_id)
            || !proc_status_dropped(pid)
        {
            return Err(ProviderError::Conflict);
        }
        active.pinned_real_exe.matches_process_image(pid)?;
        if spec.invocation_kind == InvocationKind::InterpreterWithPayload
            && let Some(ref stamp) = spec.launch_program_stamp
        {
            pin_regular_executable_file(&spec.program, self.expected_owner_uid(), stamp)?;
        }
        if read_proc_start_ticks(pid).map_err(|_| ProviderError::Conflict)? != start_ticks {
            return Err(ProviderError::Conflict);
        }
        Ok(())
    }

    fn revoke_and_release(
        &self,
        lease: ScopeGuardLease,
        _reason: GuardReleaseReason,
    ) -> Result<(), ProviderError> {
        let mut active = {
            let mut guard = self.runtime.lock().map_err(|_| ProviderError::Busy)?;
            let current = guard.active.take().ok_or(ProviderError::Conflict)?;
            if current.lease_id != lease.lease_id || current.key.generation != lease.generation {
                guard.active = Some(current);
                return Err(ProviderError::Conflict);
            }
            current
        };

        let mut lifecycle = active.lifecycle.take().ok_or(ProviderError::Conflict)?;
        // Phase 1: withdraw active routes & restore fail-closed deny-only inet guard immediately.
        lifecycle
            .revoke(active.spec, active.spec.owner)
            .map_err(|_| ProviderError::Conflict)?;

        // Phase 2: terminate only processes proven to belong to our launched root's tree.
        if let Some((root_pid, root_start)) = active.launched_root {
            self.terminate_owned_descendants(&active, root_pid, root_start);
        }

        // Phase 3: refuse populated scopes cleanly (leaving foreign processes unharmed & inet blocked).
        if lifecycle.release(active.spec, active.spec.owner).is_err() {
            drop(lifecycle);
            return Err(ProviderError::Conflict);
        }
        drop(lifecycle);

        let _ = remove_launch_admission(&self.state_dir, active.key);
        let req = CombinedRecoveryRequest {
            key: active.key,
            allowed_uid: self.allowed_uid,
        };
        if self.fixture {
            recover_associated_scope_fixture(&self.state_dir, req)
        } else {
            recover_associated_scope(&self.state_dir, req)
        }
        .map_err(|_| ProviderError::Conflict)?;
        Ok(())
    }
}

fn read_proc_start_ticks(pid: u32) -> Result<u64, BackendError> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| BackendError)?;
    let (_, tail) = raw.rsplit_once(')').ok_or(BackendError)?;
    let mut fields = tail.split_whitespace();
    let state = fields.next().ok_or(BackendError)?;
    if matches!(state, "Z" | "X") {
        return Err(BackendError);
    }
    fields
        .nth(18)
        .ok_or(BackendError)?
        .parse()
        .map_err(|_| BackendError)
}

fn read_proc_ppid(pid: u32) -> Option<u32> {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))?
        .trim()
        .parse()
        .ok()
}

fn descends_from(mut pid: u32, root_pid: u32, parents: &HashMap<u32, u32>) -> bool {
    let mut visited = HashSet::new();
    for _ in 0..MAX_SCOPE_SCAN {
        if pid == root_pid {
            return true;
        }
        if !visited.insert(pid) {
            return false;
        }
        let Some(&ppid) = parents.get(&pid) else {
            return read_proc_ppid(pid).is_some_and(|p| p == root_pid);
        };
        if ppid == 0 || ppid == 1 || ppid == pid {
            return false;
        }
        pid = ppid;
    }
    false
}

fn proc_status_dropped(pid: u32) -> bool {
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    if field("NoNewPrivs:") != Some("1") {
        return false;
    }
    ["CapEff:", "CapPrm:", "CapBnd:", "CapInh:", "CapAmb:"]
        .iter()
        .all(|name| {
            field(name)
                .and_then(|v| u64::from_str_radix(v, 16).ok())
                .is_some_and(|val| val == 0)
        })
}

fn admission_checksum(record: &LaunchAdmissionRecord) -> Result<String, BackendError> {
    let bytes = serde_json::to_vec(record).map_err(|_| BackendError)?;
    Ok(hex::encode(digest(&SHA256, &bytes).as_ref()))
}

fn admission_path(state_dir: &Path, key: RouteKey) -> Result<PathBuf, BackendError> {
    validate_key(key)?;
    Ok(state_dir
        .join(ADMISSIONS_DIR)
        .join(format!("{}-{}.json", key.slot, key.generation)))
}

fn verify_admissions_dir(
    state_dir: &Path,
    expected_owner_uid: u32,
    create: bool,
) -> Result<PathBuf, BackendError> {
    let state_meta = fs::symlink_metadata(state_dir).map_err(|_| BackendError)?;
    if !state_dir.is_absolute()
        || !state_meta.is_dir()
        || state_meta.uid() != expected_owner_uid
        || state_meta.mode() & 0o7777 != 0o700
        || fs::canonicalize(state_dir).map_err(|_| BackendError)? != state_dir
    {
        return Err(BackendError);
    }
    let dir = state_dir.join(ADMISSIONS_DIR);
    if create {
        match fs::create_dir(&dir) {
            Ok(()) => {
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                    .map_err(|_| BackendError)?;
                File::open(state_dir)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| BackendError)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(BackendError),
        }
    }
    let meta = fs::symlink_metadata(&dir).map_err(|_| BackendError)?;
    if !meta.is_dir()
        || meta.uid() != expected_owner_uid
        || meta.mode() & 0o7777 != 0o700
        || fs::canonicalize(&dir).map_err(|_| BackendError)? != dir
    {
        return Err(BackendError);
    }
    Ok(dir)
}

pub(crate) fn save_launch_admission(
    state_dir: &Path,
    record: &LaunchAdmissionRecord,
    expected_owner_uid: u32,
) -> Result<(), BackendError> {
    let dir = verify_admissions_dir(state_dir, expected_owner_uid, true)?;
    let path = admission_path(state_dir, record.route_spec.key)?;
    let envelope = LaunchAdmissionEnvelope {
        record: record.clone(),
        checksum: admission_checksum(record)?,
    };
    let encoded = serde_json::to_vec(&envelope).map_err(|_| BackendError)?;
    if encoded.len() as u64 > ADMISSION_LIMIT {
        return Err(BackendError);
    }
    let tmp = dir.join(format!(
        "{}-{}.json.tmp.{}",
        record.route_spec.key.slot,
        record.route_spec.key.generation,
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    let fd = open(
        &tmp,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| BackendError)?;
    let mut file = File::from(fd);
    let meta = file.metadata().map_err(|_| BackendError)?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != expected_owner_uid
        || meta.mode() & 0o7777 != 0o600
    {
        let _ = fs::remove_file(&tmp);
        return Err(BackendError);
    }
    if file.write_all(&encoded).is_err() || file.sync_all().is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(BackendError);
    }
    drop(file);
    if fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(BackendError);
    }
    File::open(&dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| BackendError)
}

pub(crate) fn load_and_verify_launch_admission(
    state_dir: &Path,
    key: RouteKey,
    expected: &LaunchAdmissionRecord,
    expected_owner_uid: u32,
) -> Result<(), BackendError> {
    let dir = verify_admissions_dir(state_dir, expected_owner_uid, false)?;
    drop(dir);
    let path = admission_path(state_dir, key)?;
    let sym = fs::symlink_metadata(&path).map_err(|_| BackendError)?;
    if !sym.is_file()
        || sym.nlink() != 1
        || sym.uid() != expected_owner_uid
        || sym.mode() & 0o7777 != 0o600
        || sym.len() > ADMISSION_LIMIT
    {
        return Err(BackendError);
    }
    let fd = open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| BackendError)?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| BackendError)?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != expected_owner_uid
        || meta.mode() & 0o7777 != 0o600
        || identity(&file)? != (sym.dev(), sym.ino())
    {
        return Err(BackendError);
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.take(ADMISSION_LIMIT + 1)
        .read_to_end(&mut raw)
        .map_err(|_| BackendError)?;
    if raw.len() as u64 > ADMISSION_LIMIT {
        return Err(BackendError);
    }
    let envelope: LaunchAdmissionEnvelope =
        serde_json::from_slice(&raw).map_err(|_| BackendError)?;
    if admission_checksum(&envelope.record)? != envelope.checksum
        || &envelope.record != expected
        || envelope.record.version != LAUNCH_ADMISSION_VERSION
    {
        return Err(BackendError);
    }
    Ok(())
}

pub(crate) fn remove_launch_admission(state_dir: &Path, key: RouteKey) -> Result<(), BackendError> {
    let path = admission_path(state_dir, key)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(BackendError),
    }
}
