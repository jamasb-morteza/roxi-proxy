use crate::{
    adapters::{
        self,
        systemd::{self, ServiceTarget},
    },
    dto::{BootstrapState, MaintenancePlan},
    models::{
        ActivationKind, BootstrapPolicy, InstallPaths, active_version, check_entrypoints,
        verify_entrypoints, verify_managed_version,
    },
};
use roxiproxy_core::paths::AppPaths;
use roxiproxy_ipc::adapters::{RuntimeInspection, inspect_runtime, probe_service};
use roxiproxy_release::actions::verify_release;
use std::{fs, path::Path, time::Duration};

pub async fn plan_maintenance(
    paths: &AppPaths,
    install: &InstallPaths,
    state: BootstrapState,
    policy: &BootstrapPolicy,
    bundle: &Path,
) -> MaintenancePlan {
    tokio::time::timeout(
        Duration::from_secs(8),
        plan_with_service(
            paths,
            install,
            state,
            policy,
            bundle,
            &ServiceTarget::production(),
        ),
    )
    .await
    .unwrap_or_default()
}

pub(super) async fn plan_with_service(
    paths: &AppPaths,
    install: &InstallPaths,
    state: BootstrapState,
    policy: &BootstrapPolicy,
    bundle: &Path,
    service: &ServiceTarget,
) -> MaintenancePlan {
    let mut plan = MaintenancePlan::default();
    if rustix::process::geteuid().is_root()
        || install.data != paths.data_dir()
        || install.bin != paths.bin_dir()
        || !matches!(
            state,
            BootstrapState::Ready
                | BootstrapState::InstalledUnverified
                | BootstrapState::RecoveryRequired
        )
    {
        return plan;
    }
    let Ok(current) = active_version(install) else {
        return plan;
    };
    plan.current_version = Some(current.to_string());
    let file = service.file(paths);
    let Ok(unit) = systemd::render_unit(paths) else {
        return plan;
    };
    let Ok(exists) = systemd::unit_matches(&file, &unit) else {
        return plan;
    };
    let Ok(observed) = service.inspect().await else {
        return plan;
    };
    if exists && observed.require_owned(&file).is_err() || !exists && !observed.absent() {
        return plan;
    }
    if state == BootstrapState::RecoveryRequired {
        if !exists {
            return plan;
        }
        let Ok(Some(intent)) = adapters::read_intent(&install.data) else {
            return plan;
        };
        let Ok((old, target)) = intent.versions() else {
            return plan;
        };
        if intent.key_id != policy.trust.key_id() || (current != old && current != target) {
            return plan;
        }
        let valid = if intent.kind == ActivationKind::Repair {
            let mut trust = policy.trust.clone();
            trust.expected_version = old.clone();
            let dir = install.data.join("versions").join(adapters::REPAIR_PAYLOAD);
            check_entrypoints(install, true).is_ok()
                && verify_release(&dir, &trust)
                    .is_ok_and(|r| adapters::validate_version(&dir, &r).is_ok())
        } else {
            verify_entrypoints(install).is_ok()
                && verify_managed_version(install, &policy.trust, &old).is_ok()
        };
        if valid {
            plan.recovery_version = Some(old.to_string())
        }
        return plan;
    }
    if adapters::pending_activation(&install.data).unwrap_or(true) {
        return plan;
    }
    if state == BootstrapState::Ready {
        if observed.pid == 0 || observed.active != "active" {
            return plan;
        }
        let RuntimeInspection::Socket(socket) = inspect_runtime(paths) else {
            return plan;
        };
        if !probe_service(&socket, Duration::from_millis(800), observed.pid)
            .await
            .is_ok_and(|p| p.core_version == current.to_string())
        {
            return plan;
        }
    } else if observed.pid != 0 || !matches!(observed.active.as_str(), "inactive" | "failed") {
        return plan;
    }
    if check_entrypoints(install, true).is_err() {
        return plan;
    }
    let trusted_bundle = verify_release(bundle, &policy.trust).is_ok();
    if policy.trust.expected_version == current && trusted_bundle {
        plan.repair_available = true
    }
    if verify_entrypoints(install).is_err()
        || verify_managed_version(install, &policy.trust, &current).is_err()
    {
        return plan;
    }
    if policy
        .trust
        .expected_version
        .cmp_precedence(&current)
        .is_gt()
        && trusted_bundle
    {
        plan.update_version = Some(policy.trust.expected_version.to_string());
    }
    // Bound candidate enumeration and hashing. Do not follow arbitrary directory entries.
    if let Ok(entries) = fs::read_dir(install.data.join("versions")) {
        let mut candidates = entries
            .take(64)
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name();
                let name = name.to_str()?;
                let version = semver::Version::parse(name).ok()?;
                (version.to_string() == name && version.cmp_precedence(&current).is_lt())
                    .then_some(version)
            })
            .collect::<Vec<_>>();
        candidates.sort_by(|a, b| b.cmp(a));
        for candidate in candidates.into_iter().take(5) {
            if verify_managed_version(install, &policy.trust, &candidate).is_ok() {
                plan.rollback_versions.push(candidate.to_string())
            }
        }
    }
    plan
}
