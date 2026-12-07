use crate::{
    actions::{discover_bootstrap, install_core},
    adapters::{exists, fetch_payload},
    dto::{BootstrapReport, BootstrapState},
    errors::InstallError,
    models::{BootstrapPolicy, InstallPaths},
};
use roxiproxy_core::paths::AppPaths;
use roxiproxy_release::actions::verify_release;
use std::path::Path;

pub async fn bootstrap_install(
    paths: &AppPaths,
    install: &InstallPaths,
    bundle: &Path,
    policy: &BootstrapPolicy,
    consent: bool,
    offline: bool,
) -> Result<BootstrapReport, InstallError> {
    bootstrap_install_with_progress(paths, install, bundle, policy, consent, offline, |_| {}).await
}

pub async fn bootstrap_install_with_progress(
    paths: &AppPaths,
    install: &InstallPaths,
    bundle: &Path,
    policy: &BootstrapPolicy,
    consent: bool,
    offline: bool,
    mut progress: impl FnMut(&'static str),
) -> Result<BootstrapReport, InstallError> {
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if !cfg!(target_arch = "x86_64") {
        return Err(InstallError::InvalidPolicy);
    }
    if !consent {
        return Err(InstallError::ConsentRequired);
    }
    progress("discovering");
    let report = discover_bootstrap(paths, install).await?;
    if report.state == BootstrapState::Ready {
        return Ok(report);
    }
    if report.state != BootstrapState::Missing {
        return Err(InstallError::BootstrapBlocked);
    }
    // Any present bundle is authoritative: a corrupt/partial bundle never silently falls back.
    let downloaded;
    let (directory, source) = if exists(bundle)? {
        progress("bundled_payload");
        (bundle, "bundled")
    } else {
        if offline {
            return Err(InstallError::PayloadUnavailable);
        }
        let base = policy
            .download_base
            .as_ref()
            .ok_or(InstallError::PayloadUnavailable)?;
        downloaded = tempfile::tempdir()?;
        progress("downloading");
        fetch_payload(base, downloaded.path())?;
        (downloaded.path(), "downloaded")
    };
    progress("verifying");
    let release = verify_release(directory, &policy.trust)?;
    // Recheck liveness after download; installer repeats path conflict checks under lock.
    let report = discover_bootstrap(paths, install).await?;
    if report.state == BootstrapState::Ready {
        return Ok(report);
    }
    if report.state != BootstrapState::Missing {
        return Err(InstallError::BootstrapBlocked);
    }
    progress("installing");
    let installed = install_core(install, &release)?;
    progress("installed");
    let mut report = BootstrapReport::new(BootstrapState::Installed, Some("SERVICE_START_PENDING"));
    report.source = Some(source);
    report.core_version = Some(installed.version);
    Ok(report)
}
