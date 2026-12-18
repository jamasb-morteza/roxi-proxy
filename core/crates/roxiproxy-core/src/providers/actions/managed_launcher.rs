use super::{
    application_environment::assemble_launch_environment_with_argv,
    application_identity::{attribute_owned_scope, observe_application_instances_for_report},
};
use crate::{
    paths::AppPaths,
    providers::{
        adapters::applications::{managed_launcher, process_start_time},
        contracts::{DisabledProductionScopeGuard, LaunchScopeGuard},
        dto::{
            AssembleLaunchEnvironmentInput, GuardedLaunchReceipt, GuardedLaunchRequest,
            InstallManagedLauncherInput, ManagedLauncherPreview, ManagedLauncherReconcileReport,
            ManagedLauncherRecordDto, ManagedLauncherStatusReport, RestoreManagedLauncherInput,
        },
        errors::ProviderError,
        models::{
            ApplicationId, ApplicationMode, ConfinedLaunchSpec, FileIdentityStamp,
            GuardReleaseReason, OwnedScopeAnchor, ProxyOverlayScheme, ResolutionStatus,
            ScopeGuardLease, ScopeGuardStartRequest, SingleInstanceLaunchPolicy,
            SingleInstanceRisk, SingleInstanceStrategy, compute_argv_digest,
            expand_desktop_field_codes, validate_launch_targets,
        },
        repositories::SqliteProfiles,
    },
};
use rustix::fs::{Mode, OFlags, open};
use std::{
    collections::BTreeMap,
    fs::File,
    path::{Path, PathBuf},
    process::{Child, ExitStatus},
};

pub struct GuardedLaunchSession {
    receipt: GuardedLaunchReceipt,
    child: Child,
    lease: Option<ScopeGuardLease>,
    confined_spec: ConfinedLaunchSpec,
}

impl GuardedLaunchSession {
    pub fn receipt(&self) -> &GuardedLaunchReceipt {
        &self.receipt
    }

    pub fn verify_active<G: LaunchScopeGuard>(&self, guard: &G) -> Result<(), ProviderError> {
        let Some(ref lease) = self.lease else {
            return Err(ProviderError::Conflict);
        };
        guard.verify_guard_active(lease)?;
        guard.attest_launched_process(
            lease,
            self.receipt.pid,
            self.receipt.start_ticks,
            &self.confined_spec,
        )
    }

    pub fn wait_and_release<G: LaunchScopeGuard>(
        mut self,
        guard: &G,
    ) -> Result<ExitStatus, ProviderError> {
        let status = self.child.wait().map_err(|_| ProviderError::Storage)?;
        if let Some(lease) = self.lease.take() {
            guard.revoke_and_release(lease, GuardReleaseReason::ProcessExited)?;
        }
        Ok(status)
    }

    pub fn terminate_and_release<G: LaunchScopeGuard>(
        mut self,
        guard: &G,
        reason: GuardReleaseReason,
    ) -> Result<(), ProviderError> {
        let release_result = match self.lease.take() {
            Some(lease) => guard.revoke_and_release(lease, reason),
            None => Ok(()),
        };
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        release_result
    }
}

impl Drop for GuardedLaunchSession {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub fn preview_managed_launcher(
    paths: &AppPaths,
    app_id: &str,
) -> Result<ManagedLauncherPreview, ProviderError> {
    managed_launcher::preview_managed_launcher(paths, app_id)
}

pub fn preview_managed_launcher_with_roots(
    paths: &AppPaths,
    roots: &[PathBuf],
    app_id: &str,
    path_env: Option<&str>,
) -> Result<ManagedLauncherPreview, ProviderError> {
    managed_launcher::preview_managed_launcher_with_roots(paths, roots, app_id, path_env)
}

pub fn list_managed_launchers(
    paths: &AppPaths,
) -> Result<ManagedLauncherStatusReport, ProviderError> {
    managed_launcher::list_managed_launchers(paths)
}

pub fn install_managed_launcher(
    paths: &AppPaths,
    input: &InstallManagedLauncherInput,
) -> Result<ManagedLauncherRecordDto, ProviderError> {
    let home = paths
        .bin_dir()
        .parent()
        .and_then(Path::parent)
        .ok_or(ProviderError::InvalidField("home"))?;
    let data_home = paths
        .data_dir()
        .parent()
        .ok_or(ProviderError::InvalidField("data_home"))?;
    let mut roots = vec![data_home.join("applications")];
    let dirs =
        std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
    roots.extend(
        dirs.split(':')
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).join("applications")),
    );
    roots.extend([
        home.join(".local/share/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    ]);
    roots.retain(|p| p.is_dir());
    let path_env = std::env::var("PATH").ok();
    managed_launcher::install_managed_launcher_with_roots(paths, &roots, input, path_env.as_deref())
}

pub fn install_managed_launcher_with_roots(
    paths: &AppPaths,
    roots: &[PathBuf],
    input: &InstallManagedLauncherInput,
    path_env: Option<&str>,
) -> Result<ManagedLauncherRecordDto, ProviderError> {
    managed_launcher::install_managed_launcher_with_roots(paths, roots, input, path_env)
}

pub fn restore_managed_launcher(
    paths: &AppPaths,
    input: &RestoreManagedLauncherInput,
) -> Result<ManagedLauncherRecordDto, ProviderError> {
    managed_launcher::restore_managed_launcher(paths, input)
}

pub fn reconcile_managed_launchers(
    paths: &AppPaths,
) -> Result<ManagedLauncherReconcileReport, ProviderError> {
    managed_launcher::reconcile_managed_launchers(paths)
}

pub fn execute_guarded_launch(
    paths: &AppPaths,
    request: &GuardedLaunchRequest,
    session_env: &BTreeMap<String, String>,
) -> Result<GuardedLaunchSession, ProviderError> {
    execute_guarded_launch_with_guard(paths, request, session_env, &DisabledProductionScopeGuard)
}

pub fn execute_guarded_launch_with_guard<G: LaunchScopeGuard>(
    paths: &AppPaths,
    request: &GuardedLaunchRequest,
    session_env: &BTreeMap<String, String>,
    guard: &G,
) -> Result<GuardedLaunchSession, ProviderError> {
    let home = paths
        .bin_dir()
        .parent()
        .and_then(Path::parent)
        .ok_or(ProviderError::InvalidField("home"))?;
    let data_home = paths
        .data_dir()
        .parent()
        .ok_or(ProviderError::InvalidField("data_home"))?;
    let mut roots = vec![data_home.join("applications")];
    let dirs =
        std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
    roots.extend(
        dirs.split(':')
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).join("applications")),
    );
    roots.extend([
        home.join(".local/share/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    ]);
    roots.retain(|p| p.is_dir());
    let path_env = std::env::var("PATH").ok();
    execute_guarded_launch_with_guard_and_roots(
        paths,
        &roots,
        path_env.as_deref(),
        request,
        session_env,
        guard,
    )
}

fn stamp_of_regular_exe(path: &Path) -> Result<FileIdentityStamp, ProviderError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ProviderError::Conflict)?;
    let meta = File::from(fd)
        .metadata()
        .map_err(|_| ProviderError::Conflict)?;
    if !meta.is_file() {
        return Err(ProviderError::Conflict);
    }
    Ok(FileIdentityStamp::from_metadata(&meta))
}

/// Independently re-check an active SQLite application/group/profile policy snapshot
/// against a previously admitted `ScopeGuardStartRequest`.
pub fn verify_scope_guard_policy_snapshot(
    data_dir: &Path,
    expected_owner_uid: u32,
    request: &ScopeGuardStartRequest,
) -> Result<(), ProviderError> {
    let store = SqliteProfiles::open_existing_for_owner(data_dir, expected_owner_uid)?;
    let snapshot = store
        .application_effective_policy_snapshot(&request.application_id)
        .map_err(|err| match err {
            ProviderError::NotFound => ProviderError::Conflict,
            other => other,
        })?;
    if snapshot.application.revision != request.application_revision
        || snapshot.group.as_ref().map(|g| g.id.as_str()) != request.group_id.as_deref()
        || snapshot.group.as_ref().map(|g| g.revision) != request.group_revision
    {
        return Err(ProviderError::Conflict);
    }
    let policy = snapshot.effective_policy().ok_or(ProviderError::Conflict)?;
    if matches!(
        policy.mode,
        ApplicationMode::NetworkProxy | ApplicationMode::WholeDevice
    ) {
        return Err(ProviderError::UnsupportedOperation);
    }
    if policy.mode != request.effective_mode {
        return Err(ProviderError::Conflict);
    }
    if policy.mode == ApplicationMode::Direct {
        if !request.explicit_direct_confirmed
            || request.profile_id.is_some()
            || request.profile_revision.is_some()
        {
            return Err(ProviderError::Conflict);
        }
    } else {
        let Some(ref prof) = snapshot.profile else {
            return Err(ProviderError::Conflict);
        };
        if Some(&prof.id) != request.profile_id.as_ref()
            || Some(prof.revision) != request.profile_revision
            || policy.profile_id.as_ref() != Some(&prof.id)
            || policy.profile_revision != Some(prof.revision)
        {
            return Err(ProviderError::Conflict);
        }
    }
    Ok(())
}

pub fn execute_guarded_launch_with_guard_and_roots<G: LaunchScopeGuard>(
    paths: &AppPaths,
    roots: &[PathBuf],
    path_env: Option<&str>,
    request: &GuardedLaunchRequest,
    session_env: &BTreeMap<String, String>,
    guard: &G,
) -> Result<GuardedLaunchSession, ProviderError> {
    if !request.consent {
        return Err(ProviderError::ConsentRequired);
    }
    validate_launch_targets(&request.launch_targets)?;
    let id = ApplicationId::parse(&request.application_id)?;

    let snapshot = SqliteProfiles::open_existing(paths.data_dir())?
        .application_effective_policy_snapshot(&id)?;
    if snapshot.application.revision != request.expected_application_revision {
        return Err(ProviderError::Conflict);
    }
    let policy = snapshot
        .effective_policy()
        .cloned()
        .ok_or(ProviderError::InvalidField("application_policy"))?;
    if matches!(
        policy.mode,
        ApplicationMode::NetworkProxy | ApplicationMode::WholeDevice
    ) {
        return Err(ProviderError::UnsupportedOperation);
    }
    if policy.mode == ApplicationMode::Direct {
        if !request.explicit_direct_confirmed {
            return Err(ProviderError::ConsentRequired);
        }
    } else {
        let Some(ref prof) = snapshot.profile else {
            return Err(ProviderError::Conflict);
        };
        if Some(prof.revision) != policy.profile_revision {
            return Err(ProviderError::Conflict);
        }
    }

    let orig_ctx =
        managed_launcher::resolve_original_context_for_launch(paths, roots, id.as_str(), path_env)?;
    if orig_ctx.identity.review_digest != request.expected_identity_digest {
        return Err(ProviderError::Conflict);
    }
    if !matches!(
        orig_ctx.identity.status,
        ResolutionStatus::Resolved | ResolutionStatus::ResolvedWithWarnings
    ) || !orig_ctx.identity.real_executable_safe
    {
        return Err(ProviderError::InvalidField(
            "application_executable_unavailable",
        ));
    }
    let real_executable =
        orig_ctx
            .identity
            .real_executable
            .as_deref()
            .ok_or(ProviderError::InvalidField(
                "application_executable_unavailable",
            ))?;
    let real_executable_stamp =
        orig_ctx
            .identity
            .real_executable_stamp
            .clone()
            .ok_or(ProviderError::InvalidField(
                "application_executable_unavailable",
            ))?;

    let single_instance_strategy = match orig_ctx.identity.instance_separation.single_instance_risk
    {
        SingleInstanceRisk::DedicatedBinary => SingleInstanceStrategy::DedicatedBinaryAllowed,
        SingleInstanceRisk::IsolatedByProfile => SingleInstanceStrategy::IsolatedProfileAllowed,
        SingleInstanceRisk::IsolatedByPayload => SingleInstanceStrategy::IsolatedPayloadAllowed,
        SingleInstanceRisk::DbusActivatableBypass => SingleInstanceStrategy::DbusActivationDisabled,
        SingleInstanceRisk::SharedDefaultProfile | SingleInstanceRisk::UnknownSharedHost => {
            return Err(ProviderError::UnsupportedOperation);
        }
    };

    let obs = observe_application_instances_for_report(&orig_ctx.identity)?;
    if !obs.ambiguous_same_executable_instances.is_empty() || !obs.matched_instances.is_empty() {
        return Err(ProviderError::Conflict);
    }
    if request.single_instance_policy == SingleInstanceLaunchPolicy::RefuseIfRunning
        && !obs.distinct_same_executable_instances.is_empty()
    {
        return Err(ProviderError::Conflict);
    }

    let expanded_argv = expand_desktop_field_codes(
        &orig_ctx.launch_meta.raw_exec_tokens,
        &request.launch_targets,
        orig_ctx.launch_meta.icon.as_deref(),
        orig_ctx.launch_meta.app_name.as_deref(),
        orig_ctx.launch_meta.desktop_file.as_deref(),
    )?;
    let expanded_argv_digest = compute_argv_digest(&expanded_argv);
    let (interpreter_payload_path, interpreter_payload_stamp) = orig_ctx
        .identity
        .interpreter_contract
        .as_ref()
        .map(|contract| {
            (
                contract.payload_target.as_ref().map(PathBuf::from),
                contract.payload_stamp.clone(),
            )
        })
        .unwrap_or((None, None));

    let start_req = ScopeGuardStartRequest {
        application_id: id.clone(),
        application_revision: snapshot.application.revision,
        group_id: snapshot.group.as_ref().map(|g| g.id.as_str().to_owned()),
        group_revision: snapshot.group.as_ref().map(|g| g.revision),
        effective_mode: policy.mode,
        profile_id: policy.profile_id.clone(),
        profile_revision: policy.profile_revision,
        identity_review_digest: orig_ctx.identity.review_digest.clone(),
        instance_fingerprint: orig_ctx
            .identity
            .instance_separation
            .instance_fingerprint
            .clone(),
        real_executable_path: PathBuf::from(real_executable),
        real_executable_stamp: real_executable_stamp.clone(),
        invocation_kind: orig_ctx.identity.invocation_kind,
        expanded_argv_digest: expanded_argv_digest.clone(),
        interpreter_payload_path,
        interpreter_payload_stamp,
        explicit_direct_confirmed: request.explicit_direct_confirmed,
    };

    let lease = guard.start_scope_and_guard(&start_req)?;
    if !lease.guard_active {
        let _ = guard.revoke_and_release(lease, GuardReleaseReason::LaunchInvalidated);
        return Err(ProviderError::Conflict);
    }
    if policy.mode != ApplicationMode::Direct
        && lease
            .proxy_overlay
            .as_ref()
            .is_some_and(|o| o.scheme == ProxyOverlayScheme::Direct)
    {
        let _ = guard.revoke_and_release(lease, GuardReleaseReason::LaunchInvalidated);
        return Err(ProviderError::Conflict);
    }

    let (assembled, env_report) = match assemble_launch_environment_with_argv(
        paths,
        AssembleLaunchEnvironmentInput {
            application_id: id.as_str().to_owned(),
            proxy_overlay: lease.proxy_overlay.clone(),
        },
        session_env,
        Some(expanded_argv),
        Some(&orig_ctx.effective_roots),
    ) {
        Ok(res) => res,
        Err(err) => {
            let _ = guard.revoke_and_release(lease, GuardReleaseReason::PreExecAborted);
            return Err(err);
        }
    };
    if env_report.global_environment_mutated {
        let _ = guard.revoke_and_release(lease, GuardReleaseReason::PreExecAborted);
        return Err(ProviderError::Storage);
    }

    // Pre-exec double-check fence: guard active, binary stamp unchanged, DB revision unchanged.
    if guard.verify_guard_active(&lease).is_err()
        || stamp_of_regular_exe(Path::new(real_executable))
            .ok()
            .as_ref()
            != Some(&real_executable_stamp)
    {
        let _ = guard.revoke_and_release(lease, GuardReleaseReason::PreExecAborted);
        return Err(ProviderError::Conflict);
    }
    let pre_exec_snapshot = SqliteProfiles::open_existing(paths.data_dir())
        .and_then(|s| s.application_effective_policy_snapshot(&id));
    let snapshot_unchanged = pre_exec_snapshot.is_ok_and(|cur| {
        cur.application.revision == request.expected_application_revision
            && cur.effective_policy() == Some(&policy)
            && (policy.mode == ApplicationMode::Direct
                || cur
                    .profile
                    .as_ref()
                    .is_some_and(|p| Some(p.revision) == policy.profile_revision))
    });
    if !snapshot_unchanged {
        let _ = guard.revoke_and_release(lease, GuardReleaseReason::PreExecAborted);
        return Err(ProviderError::Conflict);
    }

    let program_path = PathBuf::from(&assembled.program);
    let launch_program_stamp = if program_path.is_absolute() {
        stamp_of_regular_exe(&program_path).ok()
    } else {
        None
    };
    let working_directory = orig_ctx
        .launch_meta
        .working_directory
        .as_deref()
        .map(PathBuf::from)
        .filter(|wd| wd.is_dir());
    let confined_spec = ConfinedLaunchSpec {
        program: program_path,
        args: assembled.args,
        env: assembled.env,
        working_directory,
        real_executable_path: PathBuf::from(real_executable),
        real_executable_stamp,
        launch_program_stamp,
        invocation_kind: orig_ctx.identity.invocation_kind,
        expanded_argv_digest,
    };

    let mut child = match guard.spawn_confined(&lease, &confined_spec) {
        Ok(c) => c,
        Err(_) => {
            let _ = guard.revoke_and_release(lease, GuardReleaseReason::SpawnFailed);
            return Err(ProviderError::Storage);
        }
    };

    let pid = child.id();
    let Some(start_ticks) = process_start_time(pid) else {
        let _ = child.kill();
        let _ = child.wait();
        let _ = guard.revoke_and_release(lease, GuardReleaseReason::SpawnFailed);
        return Err(ProviderError::Conflict);
    };

    if let Err(err) = guard.attest_launched_process(&lease, pid, start_ticks, &confined_spec) {
        let _ = child.kill();
        let _ = child.wait();
        let _ = guard.revoke_and_release(lease, GuardReleaseReason::SpawnFailed);
        return Err(err);
    }

    let anchor = match lease.scope_anchor.clone() {
        Some(OwnedScopeAnchor::DedicatedCgroupV2 {
            cgroup_path,
            cgroup_device,
            cgroup_inode,
            expected_root_pid,
        }) => OwnedScopeAnchor::DedicatedCgroupV2 {
            cgroup_path,
            cgroup_device,
            cgroup_inode,
            expected_root_pid: expected_root_pid.or(Some((pid, start_ticks))),
        },
        Some(other) => other,
        None => OwnedScopeAnchor::ProcessTreeRoot {
            root_pid: pid,
            root_start_ticks: start_ticks,
            expected_executable: None,
        },
    };
    let scope_attribution = match attribute_owned_scope(&anchor) {
        Ok(rep) => rep,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = guard.revoke_and_release(lease, GuardReleaseReason::SpawnFailed);
            return Err(err);
        }
    };

    let receipt = GuardedLaunchReceipt {
        schema_version: 1,
        application_id: id.as_str().to_owned(),
        application_revision: snapshot.application.revision,
        effective_mode: policy.mode,
        profile_id: policy.profile_id.map(|p| p.as_str().to_owned()),
        profile_revision: policy.profile_revision,
        lease_id: lease.lease_id.clone(),
        generation: lease.generation,
        pid,
        start_ticks,
        direct_fallback: false,
        global_environment_mutated: false,
        field_codes_preserved: orig_ctx.identity.xdg_identity.field_codes,
        single_instance_strategy,
        scope_attribution,
    };

    Ok(GuardedLaunchSession {
        receipt,
        child,
        lease: Some(lease),
        confined_spec,
    })
}
