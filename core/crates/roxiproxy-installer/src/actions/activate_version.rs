use super::lifecycle_service::{prepare_unit, start_owned, stop_owned, wait_ready};
use crate::{
    adapters::{
        InstallLock, create_link, ensure_directory, repair_version, stage_version, switch_current,
        sync_dir, systemd, verify_link,
    },
    dto::ActivationReport,
    errors::InstallError,
    models::{
        InstallPaths, active_version, check_entrypoints, verify_entrypoints,
        verify_managed_version, version_target,
    },
};
use roxiproxy_core::paths::AppPaths;
use roxiproxy_release::{actions::verify_release, models::TrustPolicy};
use std::path::Path;

pub enum ActivationOperation<'a> {
    Update(&'a Path),
    Repair(&'a Path),
    Rollback(semver::Version),
}

/// Serialized managed lifecycle only. No package-managed or arbitrary daemon operations.
pub async fn activate_version(
    paths: &AppPaths,
    install: &InstallPaths,
    trust: &TrustPolicy,
    operation: ActivationOperation<'_>,
) -> Result<ActivationReport, InstallError> {
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if install.data != paths.data_dir() || install.bin != paths.bin_dir() {
        return Err(InstallError::InvalidPaths);
    }
    activate_with_service(
        paths,
        install,
        trust,
        operation,
        &systemd::ServiceTarget::production(),
    )
    .await
}

pub(super) async fn activate_with_service(
    paths: &AppPaths,
    install: &InstallPaths,
    trust: &TrustPolicy,
    operation: ActivationOperation<'_>,
    service: &systemd::ServiceTarget,
) -> Result<ActivationReport, InstallError> {
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if install.data != paths.data_dir() || install.bin != paths.bin_dir() {
        return Err(InstallError::InvalidPaths);
    }
    ensure_directory(&install.data)?;
    let _lock = InstallLock::acquire(&install.data.join("install.lock"))?;
    crate::adapters::require_no_activation(&install.data)?;
    let versions = install.data.join("versions");
    ensure_directory(&versions)?;
    ensure_directory(&install.bin)?;
    let old = active_version(install)?;
    let repair = matches!(operation, ActivationOperation::Repair(_));
    let (release, next, state) = match operation {
        ActivationOperation::Update(bundle) => {
            if trust.expected_version.cmp_precedence(&old).is_le() {
                return Err(InstallError::DowngradeForbidden);
            }
            (
                verify_release(bundle, trust)?,
                trust.expected_version.clone(),
                "updated",
            )
        }
        ActivationOperation::Repair(bundle) => {
            if trust.expected_version != old {
                return Err(InstallError::VersionConflict);
            }
            (verify_release(bundle, trust)?, old.clone(), "repaired")
        }
        ActivationOperation::Rollback(version) => {
            if version.cmp_precedence(&old).is_ge() {
                return Err(InstallError::DowngradeForbidden);
            }
            (
                verify_managed_version(install, trust, &version)?,
                version,
                "rolled_back",
            )
        }
    };
    let file = service.file(paths);
    let unit = systemd::render_unit(paths)?;
    // A repair may recreate missing managed links but never replace foreign entries.
    if repair {
        check_entrypoints(install, true)?;
    } else {
        verify_entrypoints(install)?;
        verify_managed_version(install, trust, &old)?;
        stage_version(&versions, &versions.join(next.to_string()), &release)?;
    }
    if repair {
        stage_version(
            &versions,
            &versions.join(crate::adapters::REPAIR_PAYLOAD),
            &release,
        )?;
    }
    prepare_unit(service, paths, &file, &unit).await?;
    let intent = crate::models::ActivationIntent {
        schema_version: 1,
        kind: if repair {
            crate::models::ActivationKind::Repair
        } else {
            crate::models::ActivationKind::Switch
        },
        previous: old.to_string(),
        target: next.to_string(),
        key_id: trust.key_id(),
    };
    crate::adapters::write_intent(&install.data, &intent)?;
    stop_owned(service, &file, &unit).await?;
    if repair {
        let quarantine = repair_version(&versions, &release)?;
        for name in ["roxiproxy", "roxiproxy-daemon"] {
            create_link(
                &install.bin.join(name),
                &install.data.join("current").join(name),
            )?;
        }
        sync_dir(&install.bin)?;
        verify_entrypoints(install)?;
        let started = async {
            start_owned(service, &file, &unit).await?;
            wait_ready(service, paths, &file, &unit, &next).await
        }
        .await;
        if let Err(e) = started {
            let _ = stop_owned(service, &file, &unit).await;
            return Err(e);
        }
        service.enable().await?;
        crate::adapters::clear_intent(&install.data, &intent)?;
        crate::adapters::cleanup_repair_payload(&versions, &release)?;
        return Ok(ActivationReport {
            state,
            previous_version: old.to_string(),
            version: next.to_string(),
            ready: true,
            quarantine,
        });
    }
    let from = version_target(&old);
    let to = version_target(&next);
    let activation = async {
        switch_current(&install.data, &from, &to)?;
        #[cfg(test)]
        service.after_switch().await?;
        start_owned(service, &file, &unit).await?;
        wait_ready(service, paths, &file, &unit, &next).await?;
        service.enable().await?;
        Ok::<_, InstallError>(())
    }
    .await;
    if let Err(_activation_error) = activation {
        #[cfg(test)]
        eprintln!("activation error: {_activation_error:?}");
        // Never switch under an unconfirmed running service; report rollback failure.
        if let Err(_stop_error) = stop_owned(service, &file, &unit).await {
            #[cfg(test)]
            eprintln!("rollback stop error: {_stop_error:?}");
            return Err(InstallError::RollbackFailed);
        }
        let restored = async {
            if verify_link(&install.data.join("current"), &to).unwrap_or(false) {
                switch_current(&install.data, &to, &from)?;
            } else if !verify_link(&install.data.join("current"), &from)? {
                return Err(InstallError::RollbackFailed);
            }
            start_owned(service, &file, &unit).await?;
            wait_ready(service, paths, &file, &unit, &old).await
        }
        .await;
        #[cfg(test)]
        eprintln!("restoration result: {restored:?}");
        if restored.is_ok() {
            crate::adapters::clear_intent(&install.data, &intent)?;
        }
        return Err(if restored.is_ok() {
            InstallError::ActivationRolledBack
        } else {
            InstallError::RollbackFailed
        });
    }
    crate::adapters::clear_intent(&install.data, &intent)?;
    Ok(ActivationReport {
        state,
        previous_version: old.to_string(),
        version: next.to_string(),
        ready: true,
        quarantine: None,
    })
}
