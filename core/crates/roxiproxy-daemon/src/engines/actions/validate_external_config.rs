use crate::engines::{
    dto::ConfigValidation,
    errors::SupervisorError,
    models::{ExternalLaunch, LaunchSpec},
};
use roxiproxy_core::providers::models::{Credential, EngineId, Profile};
use roxiproxy_installer::engines::actions::{
    lease_engine, probe_engine_version, require_selected, selected_engine,
};
use roxiproxy_release::models::{EngineKind, EngineTrust};
use std::{os::unix::fs::PermissionsExt, path::Path, process::Stdio, time::Duration};
use tokio::{process::Command, time::timeout};

/// Explicit configuration-only diagnostic; does not launch a listener or
/// authorize routing. Trust comes from the independently pinned engine policy.
pub async fn validate_external_config(
    root: &Path,
    profile: Profile,
    credential: Credential,
    consent: bool,
) -> Result<ConfigValidation, SupervisorError> {
    if !consent {
        return Err(SupervisorError::ConsentRequired);
    }
    let kind = match profile.spec.engine {
        EngineId::SingBox => EngineKind::SingBox,
        EngineId::Xray => EngineKind::Xray,
        _ => return Err(SupervisorError::Invalid),
    };
    let trust = selected_engine(root, kind).map_err(|_| SupervisorError::Lease)?;
    validate_selected_config(root, profile, credential, &trust, consent).await
}

/// Trusted in-process policy injection for isolated signed fixture tests.
pub async fn validate_selected_config(
    root: &Path,
    profile: Profile,
    credential: Credential,
    trust: &EngineTrust,
    consent: bool,
) -> Result<ConfigValidation, SupervisorError> {
    if !consent {
        return Err(SupervisorError::ConsentRequired);
    }
    let mut report = ConfigValidation {
        profile_id: profile.id.as_str().into(),
        revision: profile.revision,
        engine: profile.spec.engine,
        protocol: profile.spec.protocol,
        version: trust.version.to_string(),
        config_valid: false,
        runtime_ready: false,
    };
    let spec = ExternalLaunch::new(profile, credential, 0)?;
    if spec.kind() != trust.engine {
        return Err(SupervisorError::Invalid);
    }
    let lease = lease_engine(root, trust).map_err(|_| SupervisorError::Lease)?;
    require_selected(root, trust).map_err(|_| SupervisorError::Lease)?;
    let observed = probe_engine_version(root, trust, true)
        .await
        .map_err(|_| SupervisorError::Lease)?;
    if !observed.matches_release {
        return Err(SupervisorError::EngineVersionMismatch);
    }
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|_| SupervisorError::Runtime)?;
    // This address is configuration syntax only. No listener is reserved,
    // connected to, or started by this operation.
    spec.args(
        "127.0.0.1:12345".parse().expect("fixed syntax fixture"),
        dir.path(),
    )?;
    let config = dir.path().join("config.json");
    let fence = lease.runtime_fence().map_err(|_| SupervisorError::Lease)?;
    let mut command = Command::new(lease.binary());
    match trust.engine {
        EngineKind::SingBox => {
            command.arg("check");
        }
        EngineKind::Xray => {
            command.args(["run", "-test"]);
        }
    }
    let mut child = match command
        .arg("-c")
        .arg(config)
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir.path())
        .env("LANG", "C")
        .env("XRAY_JSON_STRICT", "true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            fence.confirm_exit().map_err(|_| SupervisorError::Lease)?;
            return Err(SupervisorError::ConfigValidationFailed);
        }
    };
    let result = timeout(Duration::from_secs(5), child.wait()).await;
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.start_kill();
        if !matches!(
            timeout(Duration::from_secs(2), child.wait()).await,
            Ok(Ok(_))
        ) {
            return Err(SupervisorError::ConfigValidationFailed);
        }
    }
    fence.confirm_exit().map_err(|_| SupervisorError::Lease)?;
    if !matches!(result,Ok(Ok(status)) if status.success()) {
        return Err(SupervisorError::ConfigValidationFailed);
    }
    dir.close().map_err(|_| SupervisorError::Runtime)?;
    report.config_valid = true;
    Ok(report)
}
