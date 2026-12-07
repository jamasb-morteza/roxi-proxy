use super::{super::dto::EngineVersionProbe, lease_engine};
use crate::errors::InstallError;
use roxiproxy_release::models::{EngineKind, EngineTrust};
use std::{os::unix::fs::PermissionsExt, path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

fn parse_version(kind: EngineKind, output: &[u8]) -> Result<String, InstallError> {
    let text = std::str::from_utf8(output).map_err(|_| InstallError::EngineVersionProbe)?;
    let first = text
        .lines()
        .next()
        .ok_or(InstallError::EngineVersionProbe)?;
    let prefix = match kind {
        EngineKind::SingBox => "sing-box version ",
        EngineKind::Xray => "Xray ",
    };
    let version = first
        .strip_prefix(prefix)
        .and_then(|s| s.split_ascii_whitespace().next())
        .ok_or(InstallError::EngineVersionProbe)?;
    if version.len() > 80 {
        return Err(InstallError::EngineVersionProbe);
    }
    let parsed = semver::Version::parse(version).map_err(|_| InstallError::EngineVersionProbe)?;
    if parsed.to_string() != version {
        return Err(InstallError::EngineVersionProbe);
    }
    Ok(version.into())
}

/// Explicit execution of an independently verified managed binary only. No
/// arbitrary flags, external candidates, raw output, or connection readiness.
pub async fn probe_engine_version(
    root: &Path,
    trust: &EngineTrust,
    consent: bool,
) -> Result<EngineVersionProbe, InstallError> {
    if !consent {
        return Err(InstallError::ConsentRequired);
    }
    let lease = lease_engine(root, trust)?;
    let scratch = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let fence = lease.runtime_fence()?;
    let mut child = match Command::new(lease.binary())
        .arg("version")
        .current_dir(scratch.path())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", scratch.path())
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(_) => {
            fence.confirm_exit()?;
            return Err(InstallError::EngineVersionProbe);
        }
    };
    let result = timeout(Duration::from_secs(3), async {
        let mut output = vec![];
        child
            .stdout
            .take()
            .ok_or(InstallError::EngineVersionProbe)?
            .take(4097)
            .read_to_end(&mut output)
            .await
            .map_err(|_| InstallError::EngineVersionProbe)?;
        if output.len() > 4096 {
            return Err(InstallError::EngineVersionProbe);
        }
        let status = child
            .wait()
            .await
            .map_err(|_| InstallError::EngineVersionProbe)?;
        if !status.success() {
            return Err(InstallError::EngineVersionProbe);
        }
        parse_version(trust.engine, &output)
    })
    .await;
    // Retain the durable fence if process termination cannot be confirmed.
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.start_kill();
        if !matches!(
            timeout(Duration::from_secs(2), child.wait()).await,
            Ok(Ok(_))
        ) {
            return Err(InstallError::EngineVersionProbe);
        }
    }
    fence.confirm_exit()?;
    let reported = result.map_err(|_| InstallError::EngineVersionProbe)??;
    Ok(EngineVersionProbe {
        engine: trust.engine,
        version: trust.version.to_string(),
        matches_release: reported == trust.version.to_string(),
        reported_version: reported,
        runtime_ready: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_output_is_exact_bounded_and_engine_specific() {
        assert_eq!(
            parse_version(
                EngineKind::SingBox,
                b"sing-box version 1.14.8\n\nEnvironment: linux/amd64\n"
            )
            .unwrap(),
            "1.14.8"
        );
        assert_eq!(
            parse_version(EngineKind::Xray, b"Xray 26.1.2 (Xray, test)\n").unwrap(),
            "26.1.2"
        );
        assert!(parse_version(EngineKind::SingBox, b"Xray 26.1.2").is_err());
        assert!(parse_version(EngineKind::Xray, b"Xray not-version").is_err());
    }
}
