use super::super::dto::EngineReport;
use super::install_engine;
use crate::{
    adapters::download::copy_artifact,
    dto::{ReleaseFile, TransferProgress},
    errors::InstallError,
};
use roxiproxy_release::{
    actions::engine_artifact_size,
    models::{EngineKind, EngineTrust},
};
use std::{fs, os::unix::fs::OpenOptionsExt, path::Path, time::Duration};
use url::Url;

pub enum EngineInstallEvent {
    Stage(&'static str),
    Transfer(TransferProgress),
}

fn fetch(
    agent: &ureq::Agent,
    base: &Url,
    dir: &Path,
    file: ReleaseFile,
    expected: Option<u64>,
    mut progress: impl FnMut(TransferProgress),
) -> Result<(), InstallError> {
    let url = base
        .join(file.name())
        .map_err(|_| InstallError::InvalidPolicy)?;
    let mut response = agent
        .get(url.as_str())
        .call()
        .map_err(|_| InstallError::DownloadFailed)?;
    if response.status().as_u16() != 200 {
        return Err(InstallError::DownloadFailed);
    }
    let length = response.body().content_length();
    if expected.zip(length).is_some_and(|(a, b)| a != b) {
        return Err(InstallError::DownloadFailed);
    }
    let mut output = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join(file.name()))?;
    copy_artifact(
        &mut response.body_mut().as_reader(),
        &mut output,
        file,
        expected.or(length),
        &mut progress,
    )
}
fn fetch_engine(
    agent: &ureq::Agent,
    base: &Url,
    dir: &Path,
    trust: &EngineTrust,
    mut progress: impl FnMut(TransferProgress),
) -> Result<(), InstallError> {
    for file in [ReleaseFile::EngineManifest, ReleaseFile::EngineSignature] {
        fetch(agent, base, dir, file, None, &mut progress)?;
    }
    // Never fetch a large executable until its signed size and target are authenticated.
    let size = engine_artifact_size(dir, trust)?;
    let file = match trust.engine {
        EngineKind::SingBox => ReleaseFile::SingBox,
        EngineKind::Xray => ReleaseFile::Xray,
    };
    fetch(agent, base, dir, file, Some(size), progress)
}
pub fn install_engine_online(
    root: &Path,
    base: &Url,
    trust: &EngineTrust,
    consent: bool,
    progress: impl FnMut(EngineInstallEvent),
) -> Result<EngineReport, InstallError> {
    if !consent {
        return Err(InstallError::ConsentRequired);
    }
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if !cfg!(target_arch = "x86_64")
        || base.scheme() != "https"
        || !base.path().ends_with('/')
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(InstallError::InvalidPolicy);
    }
    // No implicit replacement of an existing corrupted release.
    let status = super::inspect_engine(root, trust)?;
    if status.state == "installed_verified" {
        return Ok(status);
    }
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(60)))
        .build()
        .into();
    acquire_with_agent(root, base, trust, &agent, dir.path(), progress)
}
fn acquire_with_agent(
    root: &Path,
    base: &Url,
    trust: &EngineTrust,
    agent: &ureq::Agent,
    dir: &Path,
    mut progress: impl FnMut(EngineInstallEvent),
) -> Result<EngineReport, InstallError> {
    progress(EngineInstallEvent::Stage("downloading"));
    fetch_engine(agent, base, dir, trust, |e| {
        progress(EngineInstallEvent::Transfer(e))
    })?;
    install_engine(root, dir, trust, true, |s| {
        progress(EngineInstallEvent::Stage(s))
    })
}

#[cfg(test)]
mod acceptance {
    use super::*;
    #[test]
    #[ignore = "requires disposable loopback TLS and Ed25519 signed engine fixture"]
    fn actual_signed_engine_https() {
        use ureq::tls::{Certificate, RootCerts, TlsConfig};
        let pem = fs::read(std::env::var("ROXI_TEST_TLS_CA").unwrap()).unwrap();
        let base = Url::parse(&std::env::var("ROXI_TEST_TLS_URL").unwrap()).unwrap();
        assert_eq!(base.scheme(), "https");
        assert_eq!(base.host_str(), Some("127.0.0.1"));
        let key = hex::decode(std::env::var("ROXI_TEST_ENGINE_KEY").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let trust = EngineTrust {
            engine: EngineKind::Xray,
            version: "2.0.0".parse().unwrap(),
            public_key: key,
        };
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(8)))
            .tls_config(
                TlsConfig::builder()
                    .root_certs(RootCerts::from([Certificate::from_pem(&pem).unwrap()]))
                    .build(),
            )
            .build()
            .into();
        let root = tempfile::tempdir().unwrap();
        let providers = root.path().join("providers");
        let dir = tempfile::tempdir().unwrap();
        let mut phases = vec![];
        let mut samples = vec![];
        let report = acquire_with_agent(
            &providers,
            &base.join("good/").unwrap(),
            &trust,
            &agent,
            dir.path(),
            |event| match event {
                EngineInstallEvent::Stage(s) => phases.push(s),
                EngineInstallEvent::Transfer(t) => samples.push(t),
            },
        )
        .unwrap();
        assert_eq!(
            phases,
            ["downloading", "verifying", "installing", "installed"]
        );
        assert_eq!(report.state, "installed_verified");
        assert!(!report.process_started);
        assert!(samples.iter().all(TransferProgress::valid));
        let binary = samples
            .iter()
            .filter(|s| s.file == ReleaseFile::Xray)
            .collect::<Vec<_>>();
        let last = binary.last().unwrap();
        assert!(last.complete);
        assert_eq!(last.total, report.verified_size);
        assert!(
            binary
                .iter()
                .any(|s| s.received > 0 && !s.complete && s.eta_seconds.is_some())
        );
        assert_eq!(
            super::super::inspect_engine(&providers, &trust)
                .unwrap()
                .state,
            "installed_verified"
        );
        println!(
            "Actual signed HTTPS engine: {} bytes, observed {} transfer samples, phases {:?}",
            last.received,
            samples.len(),
            phases
        );
        let invalid_root = tempfile::tempdir().unwrap();
        let invalid = invalid_root.path().join("providers");
        let invalid_dir = tempfile::tempdir().unwrap();
        let mut invalid_samples = vec![];
        assert!(
            acquire_with_agent(
                &invalid,
                &base.join("bad/").unwrap(),
                &trust,
                &agent,
                invalid_dir.path(),
                |event| {
                    if let EngineInstallEvent::Transfer(t) = event {
                        invalid_samples.push(t)
                    }
                }
            )
            .is_err()
        );
        assert!(!invalid.exists());
        assert!(invalid_samples.iter().all(|s| s.file != ReleaseFile::Xray));
        assert!(!invalid_dir.path().join("xray").exists());
    }
}
