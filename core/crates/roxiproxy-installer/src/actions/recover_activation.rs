use super::lifecycle_service::{prepare_unit, require_owned, start_owned, stop_owned, wait_ready};
use crate::{
    adapters::{
        self, InstallLock, ensure_directory,
        systemd::{self, ServiceTarget},
    },
    dto::RecoveryReport,
    errors::InstallError,
    models::{
        ActivationKind, InstallPaths, active_version, check_entrypoints, verify_entrypoints,
        verify_managed_version, version_target,
    },
};
use roxiproxy_core::paths::AppPaths;
use roxiproxy_release::{actions::verify_release, models::TrustPolicy};

pub async fn recover_activation(
    paths: &AppPaths,
    install: &InstallPaths,
    trust: &TrustPolicy,
) -> Result<RecoveryReport, InstallError> {
    recover_with_service(paths, install, trust, &ServiceTarget::production()).await
}

pub(super) async fn recover_with_service(
    paths: &AppPaths,
    install: &InstallPaths,
    trust: &TrustPolicy,
    service: &ServiceTarget,
) -> Result<RecoveryReport, InstallError> {
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if install.data != paths.data_dir() || install.bin != paths.bin_dir() {
        return Err(InstallError::InvalidPaths);
    }
    ensure_directory(&install.data)?;
    let _lock = InstallLock::acquire(&install.data.join("install.lock"))?;
    let versions = install.data.join("versions");
    ensure_directory(&versions)?;
    let Some(intent) = adapters::read_intent(&install.data)? else {
        let (cleaned, mut retained) = adapters::clean_orphans(&install.data)?;
        let mut cleaned = cleaned;
        let payload = versions.join(adapters::REPAIR_PAYLOAD);
        if adapters::exists(&payload)? {
            // Recover only known signed bytes for the active version; leave all unknown data.
            let verified = (|| {
                let active = active_version(install)?;
                let mut policy = trust.clone();
                policy.expected_version = active;
                let release = verify_release(&payload, &policy)?;
                adapters::validate_version(&payload, &release)?;
                Ok::<_, InstallError>(release)
            })();
            if let Ok(release) = verified {
                adapters::cleanup_repair_payload(&versions, &release)?;
                cleaned += 1;
            } else {
                retained += 1;
            }
        }
        return Ok(RecoveryReport {
            state: "no_pending_activation",
            version: None,
            ready: false,
            cleaned,
            retained,
        });
    };
    let (old, target) = intent.versions()?;
    if intent.key_id != trust.key_id() {
        return Err(InstallError::InvalidJournal);
    }
    let current = active_version(install)?;
    if current != old && current != target {
        return Err(InstallError::InvalidJournal);
    }
    ensure_directory(&install.bin)?;
    let file = service.file(paths);
    let unit = systemd::render_unit(paths)?;
    // The intent is published only after the unit was prepared. Never take over another unit.
    require_owned(service, &file, &unit).await?;
    let repair_release = if intent.kind == ActivationKind::Repair {
        check_entrypoints(install, true)?;
        let mut policy = trust.clone();
        policy.expected_version = old.clone();
        let dir = versions.join(adapters::REPAIR_PAYLOAD);
        let release = verify_release(&dir, &policy)?;
        adapters::validate_version(&dir, &release)?;
        Some(release)
    } else {
        verify_entrypoints(install)?;
        verify_managed_version(install, trust, &old)?;
        None
    };
    stop_owned(service, &file, &unit).await?;
    // Check runtime after stopping only the owned unit, before switching or starting.
    prepare_unit(service, paths, &file, &unit).await?;
    if let Some(release) = &repair_release {
        adapters::repair_version(&versions, release)?;
        for name in ["roxiproxy", "roxiproxy-daemon"] {
            adapters::create_link(
                &install.bin.join(name),
                &install.data.join("current").join(name),
            )?;
        }
        adapters::sync_dir(&install.bin)?;
        verify_entrypoints(install)?;
    } else if current == target {
        adapters::switch_current(
            &install.data,
            &version_target(&target),
            &version_target(&old),
        )?;
    }
    verify_managed_version(install, trust, &old)?;
    let result = async {
        start_owned(service, &file, &unit).await?;
        wait_ready(service, paths, &file, &unit, &old).await?;
        service.enable().await
    }
    .await;
    if let Err(error) = result {
        let _ = stop_owned(service, &file, &unit).await;
        return Err(error);
    }
    adapters::clear_intent(&install.data, &intent)?;
    if let Some(release) = &repair_release {
        adapters::cleanup_repair_payload(&versions, release)?;
    }
    let (cleaned, retained) = adapters::clean_orphans(&install.data)?;
    Ok(RecoveryReport {
        state: if repair_release.is_some() {
            "repair_recovered"
        } else {
            "previous_version_restored"
        },
        version: Some(old.to_string()),
        ready: true,
        cleaned,
        retained,
    })
}
