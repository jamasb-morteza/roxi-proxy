#![cfg(target_os = "linux")]
use ring::{
    digest,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use roxiproxy_installer::{
    actions::install_core, adapters::InstallLock, errors::InstallError, models::InstallPaths,
};
use roxiproxy_release::{
    actions::verify_release,
    dto::{ArtifactEntry, ReleaseManifest},
    models::{TrustPolicy, VerifiedRelease},
};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
};

struct Fixture {
    _root: tempfile::TempDir,
    paths: InstallPaths,
    payload: PathBuf,
    key: Ed25519KeyPair,
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, bytes))
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("share/roxiproxy");
        let bin = root.path().join("bin");
        let payload = root.path().join("payload");
        fs::create_dir(&payload).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        Self {
            _root: root,
            paths: InstallPaths {
                data,
                bin,
                external_bins: vec![],
            },
            payload,
            key,
        }
    }

    fn release(&self, version: &str) -> VerifiedRelease {
        let policy = TrustPolicy {
            public_key: self.key.public_key().as_ref().try_into().unwrap(),
            expected_version: version.parse().unwrap(),
            expected_target: "linux-x86_64".into(),
            ipc_min: 1,
            ipc_max: 2,
        };
        // A real native ELF serves only as signed test input. It is not executed by the installer.
        let bytes = fs::read("/usr/bin/true").unwrap();
        let artifacts = ["roxiproxy", "roxiproxy-daemon"]
            .into_iter()
            .map(|name| {
                fs::write(self.payload.join(name), &bytes).unwrap();
                ArtifactEntry {
                    name: name.into(),
                    size: bytes.len() as u64,
                    sha256: sha(&bytes),
                }
            })
            .collect();
        let manifest = ReleaseManifest {
            schema_version: 1,
            product: "RoxiProxy".into(),
            version: version.into(),
            key_id: policy.key_id(),
            target: "linux-x86_64".into(),
            ipc_min: 1,
            ipc_max: 2,
            artifacts,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        fs::write(self.payload.join("release.json"), &manifest_bytes).unwrap();
        fs::write(
            self.payload.join("release.sig"),
            hex::encode(self.key.sign(&manifest_bytes)),
        )
        .unwrap();
        verify_release(&self.payload, &policy).unwrap()
    }

    fn install(&self, release: &VerifiedRelease) -> roxiproxy_installer::dto::InstallReport {
        install_core(&self.paths, release).unwrap()
    }
    fn version(&self) -> PathBuf {
        self.paths.data.join("versions/0.1.0")
    }
    fn current(&self) -> PathBuf {
        self.paths.data.join("current")
    }
}

#[test]
fn install_exact_verified_payload_and_permissions() {
    let f = Fixture::new();
    let release = f.release("0.1.0");
    // All staged content must originate from in-memory verified bytes.
    fs::remove_dir_all(&f.payload).unwrap();
    let result = f.install(&release);
    assert_eq!(result.state, "installed");
    assert!(!result.service_started);
    assert_eq!(
        fs::read_link(f.current()).unwrap(),
        PathBuf::from("versions/0.1.0")
    );
    assert_eq!(
        fs::read(f.paths.bin.join("roxiproxy")).unwrap(),
        release.artifacts()[0].bytes()
    );
    assert_eq!(
        fs::read(f.version().join("release.json")).unwrap(),
        release.manifest_bytes()
    );
    assert_eq!(
        fs::read(f.version().join("release.sig")).unwrap(),
        release.signature_bytes()
    );
    assert_eq!(
        fs::metadata(f.version()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(f.version().join("roxiproxy"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(f.version().join("release.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_dir(f.paths.data.join("versions")).unwrap().count(),
        1
    );
}

#[test]
fn idempotent_repeat_preserves_existing_version() {
    use std::os::unix::fs::MetadataExt;
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    let inode = fs::metadata(f.version().join("roxiproxy")).unwrap().ino();
    assert_eq!(f.install(&release).state, "already_installed");
    assert_eq!(
        fs::metadata(f.version().join("roxiproxy")).unwrap().ino(),
        inode
    );
    assert_eq!(
        fs::read_dir(f.paths.data.join("versions")).unwrap().count(),
        1
    );
}

#[test]
fn external_entrypoint_blocks_without_overwrite() {
    let mut f = Fixture::new();
    let release = f.release("0.1.0");
    let other = f._root.path().join("package-bin");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("roxiproxy"), "package owned").unwrap();
    f.paths.external_bins.push(other.clone());
    assert!(matches!(
        install_core(&f.paths, &release),
        Err(InstallError::Conflict(_))
    ));
    assert_eq!(
        fs::read_to_string(other.join("roxiproxy")).unwrap(),
        "package owned"
    );
    assert!(!f.current().exists());
    assert!(!f.version().exists());
}

#[test]
fn existing_user_executable_blocks_both_entrypoints() {
    let f = Fixture::new();
    let release = f.release("0.1.0");
    fs::create_dir(&f.paths.bin).unwrap();
    fs::write(f.paths.bin.join("roxiproxy-daemon"), "keep").unwrap();
    assert!(matches!(
        install_core(&f.paths, &release),
        Err(InstallError::Conflict(_))
    ));
    assert_eq!(
        fs::read_to_string(f.paths.bin.join("roxiproxy-daemon")).unwrap(),
        "keep"
    );
    assert!(!f.paths.bin.join("roxiproxy").exists());
    assert!(!f.version().exists());
}

#[test]
fn foreign_dangling_symlink_blocks_installation() {
    let f = Fixture::new();
    let release = f.release("0.1.0");
    fs::create_dir(&f.paths.bin).unwrap();
    symlink("unknown", f.paths.bin.join("roxiproxy")).unwrap();
    assert!(matches!(
        install_core(&f.paths, &release),
        Err(InstallError::Conflict(_))
    ));
    assert_eq!(
        fs::read_link(f.paths.bin.join("roxiproxy")).unwrap(),
        PathBuf::from("unknown")
    );
}

#[test]
fn active_other_version_requires_explicit_upgrade() {
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    let newer = f.release("0.2.0");
    assert!(matches!(
        install_core(&f.paths, &newer),
        Err(InstallError::UpgradeRequired)
    ));
    assert_eq!(
        fs::read_link(f.current()).unwrap(),
        PathBuf::from("versions/0.1.0")
    );
    assert!(!f.paths.data.join("versions/0.2.0").exists());
}

#[test]
fn corrupt_existing_version_never_silently_repaired() {
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    fs::write(f.version().join("roxiproxy"), "corrupt").unwrap();
    assert!(matches!(
        install_core(&f.paths, &release),
        Err(InstallError::VersionConflict)
    ));
    assert_eq!(
        fs::read_to_string(f.version().join("roxiproxy")).unwrap(),
        "corrupt"
    );
}

#[test]
fn retry_after_interrupted_activation_reuses_verified_version() {
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    fs::remove_file(f.current()).unwrap();
    fs::remove_file(f.paths.bin.join("roxiproxy-daemon")).unwrap();
    assert!(
        fs::symlink_metadata(f.paths.bin.join("roxiproxy"))
            .unwrap()
            .is_symlink()
    );
    assert_eq!(f.install(&release).state, "installed");
    assert_eq!(
        fs::read(f.paths.bin.join("roxiproxy-daemon")).unwrap(),
        release.artifacts()[1].bytes()
    );
    assert_eq!(
        fs::read_dir(f.paths.data.join("versions")).unwrap().count(),
        1
    );
}

#[test]
fn installer_lock_prevents_concurrent_activation() {
    let f = Fixture::new();
    let release = f.release("0.1.0");
    fs::create_dir_all(&f.paths.data).unwrap();
    let lock = InstallLock::acquire(&f.paths.data.join("install.lock")).unwrap();
    assert!(matches!(
        install_core(&f.paths, &release),
        Err(InstallError::Busy)
    ));
    assert!(!f.current().exists());
    drop(lock);
    f.install(&release);
}

#[test]
fn unsafe_symlink_directory_rejected() {
    let f = Fixture::new();
    let release = f.release("0.1.0");
    fs::create_dir_all(f.paths.data.parent().unwrap()).unwrap();
    let target = f._root.path().join("foreign");
    fs::create_dir(&target).unwrap();
    symlink(&target, &f.paths.data).unwrap();
    assert!(matches!(
        install_core(&f.paths, &release),
        Err(InstallError::UnsafeDirectory)
    ));
    assert_eq!(fs::read_dir(target).unwrap().count(), 0);
}

#[test]
fn unsafe_world_writable_directory_rejected() {
    let f = Fixture::new();
    let release = f.release("0.1.0");
    fs::create_dir(&f.paths.bin).unwrap();
    fs::set_permissions(&f.paths.bin, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        install_core(&f.paths, &release),
        Err(InstallError::UnsafeDirectory)
    ));
    assert_eq!(
        fs::metadata(&f.paths.bin).unwrap().permissions().mode() & 0o777,
        0o777
    );
}

#[test]
fn settings_and_provider_data_are_untouched() {
    let f = Fixture::new();
    let release = f.release("0.1.0");
    let config = f._root.path().join("config.toml");
    fs::write(&config, "keep").unwrap();
    let provider = f.paths.data.join("providers");
    fs::create_dir_all(&provider).unwrap();
    fs::write(provider.join("data"), "keep").unwrap();
    f.install(&release);
    assert_eq!(fs::read_to_string(config).unwrap(), "keep");
    assert_eq!(fs::read_to_string(provider.join("data")).unwrap(), "keep");
}

#[test]
fn existing_unmanaged_current_preserved() {
    let f = Fixture::new();
    let release = f.release("0.1.0");
    fs::create_dir_all(&f.paths.data).unwrap();
    fs::write(f.current(), "unmanaged").unwrap();
    assert!(matches!(
        install_core(&f.paths, &release),
        Err(InstallError::Conflict(_))
    ));
    assert_eq!(fs::read_to_string(f.current()).unwrap(), "unmanaged");
}

fn bootstrap_fixture(
    f: &Fixture,
) -> (
    roxiproxy_core::paths::AppPaths,
    roxiproxy_installer::models::BootstrapPolicy,
) {
    use roxiproxy_core::paths::{AppPaths, XdgEnvironment};
    use roxiproxy_installer::models::BootstrapPolicy;
    let home = f._root.path().join("home");
    let runtime = f._root.path().join("runtime");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let paths = AppPaths::from_environment(XdgEnvironment {
        home: Some(home),
        runtime_dir: Some(runtime),
        ..Default::default()
    })
    .unwrap();
    let policy =
        BootstrapPolicy::from_pins(&hex::encode(f.key.public_key().as_ref()), "0.1.0", None)
            .unwrap();
    (paths, policy)
}

#[tokio::test]
async fn bootstrap_missing_is_read_only() {
    use roxiproxy_installer::{actions::discover_bootstrap, dto::BootstrapState};
    let f = Fixture::new();
    let (paths, _) = bootstrap_fixture(&f);
    let status = discover_bootstrap(&paths, &f.paths).await.unwrap();
    assert_eq!(status.state, BootstrapState::Missing);
    assert!(status.can_install && status.consent_required);
    assert!(!f.paths.data.exists() && !f.paths.bin.exists());
}

#[tokio::test]
async fn bootstrap_requires_consent_before_install() {
    use roxiproxy_installer::actions::bootstrap_install;
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    f.release("0.1.0");
    assert!(matches!(
        bootstrap_install(&paths, &f.paths, &f.payload, &policy, false, true).await,
        Err(InstallError::ConsentRequired)
    ));
    assert!(!f.paths.data.exists());
}

#[tokio::test]
async fn bootstrap_offline_bundled_install_and_stopped_detection() {
    use roxiproxy_installer::{
        actions::{bootstrap_install, discover_bootstrap},
        dto::BootstrapState,
    };
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    f.release("0.1.0");
    let report = bootstrap_install(&paths, &f.paths, &f.payload, &policy, true, true)
        .await
        .unwrap();
    assert_eq!(report.state, BootstrapState::Installed);
    assert_eq!(report.source, Some("bundled"));
    assert_eq!(report.detail, Some("SERVICE_START_PENDING"));
    assert_eq!(
        discover_bootstrap(&paths, &f.paths).await.unwrap().state,
        BootstrapState::InstalledUnverified
    );
    assert!(matches!(
        bootstrap_install(&paths, &f.paths, &f.payload, &policy, true, true).await,
        Err(InstallError::BootstrapBlocked)
    ));
}

#[tokio::test]
async fn bootstrap_missing_bundle_without_fallback_is_explicit() {
    use roxiproxy_installer::actions::bootstrap_install;
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    let absent = f._root.path().join("absent");
    for offline in [true, false] {
        assert!(matches!(
            bootstrap_install(&paths, &f.paths, &absent, &policy, true, offline).await,
            Err(InstallError::PayloadUnavailable)
        ));
    }
    assert!(!f.paths.data.exists());
}

#[tokio::test]
async fn bootstrap_corrupt_bundle_never_downloads_fallback() {
    use roxiproxy_installer::{actions::bootstrap_install, models::BootstrapPolicy};
    let f = Fixture::new();
    let (paths, _) = bootstrap_fixture(&f);
    f.release("0.1.0");
    fs::write(f.payload.join("release.sig"), "broken").unwrap();
    let policy = BootstrapPolicy::from_pins(
        &hex::encode(f.key.public_key().as_ref()),
        "0.1.0",
        Some("https://127.0.0.1:1/releases/"),
    )
    .unwrap();
    assert!(matches!(
        bootstrap_install(&paths, &f.paths, &f.payload, &policy, true, false).await,
        Err(InstallError::Release(_))
    ));
    assert!(!f.paths.data.exists());
}

#[tokio::test]
async fn bootstrap_external_candidate_blocks_before_payload_access() {
    use roxiproxy_installer::{
        actions::{bootstrap_install, discover_bootstrap},
        dto::BootstrapState,
    };
    let mut f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    let external = f._root.path().join("external");
    fs::create_dir(&external).unwrap();
    fs::write(external.join("roxiproxy"), "do not execute").unwrap();
    f.paths.external_bins.push(external);
    assert_eq!(
        discover_bootstrap(&paths, &f.paths).await.unwrap().state,
        BootstrapState::Conflict
    );
    assert!(matches!(
        bootstrap_install(&paths, &f.paths, &f.payload, &policy, true, false).await,
        Err(InstallError::BootstrapBlocked)
    ));
    assert!(!f.paths.data.exists());
}

#[tokio::test]
async fn bootstrap_unsafe_runtime_blocks() {
    use roxiproxy_installer::{actions::discover_bootstrap, dto::BootstrapState};
    let f = Fixture::new();
    let (paths, _) = bootstrap_fixture(&f);
    fs::set_permissions(
        paths.runtime_dir().unwrap().parent().unwrap(),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert_eq!(
        discover_bootstrap(&paths, &f.paths).await.unwrap().state,
        BootstrapState::UnsafeRuntime
    );
}

#[tokio::test]
async fn bootstrap_reuses_compatible_live_core_without_installing() {
    use roxiproxy_installer::{actions::bootstrap_install, dto::BootstrapState};
    use tokio::net::UnixListener;
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    fs::create_dir(paths.runtime_dir().unwrap()).unwrap();
    fs::set_permissions(
        paths.runtime_dir().unwrap(),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let sock = paths.socket_file().unwrap();
    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        roxiproxy_ipc::handlers::serve_connection(stream, std::time::Duration::from_secs(3))
            .await
            .unwrap();
    });
    let report = bootstrap_install(&paths, &f.paths, &f.payload, &policy, true, false)
        .await
        .unwrap();
    assert_eq!(report.state, BootstrapState::Ready);
    assert_eq!(report.core_version.as_deref(), Some("0.1.0"));
    assert!(!f.paths.data.exists());
    task.await.unwrap();
}

#[test]
fn bootstrap_policy_validates_independent_https_pins() {
    use roxiproxy_installer::models::BootstrapPolicy;
    let key = "ab".repeat(32);
    for url in [
        "http://example.test/releases/",
        "https://user@example.test/releases/",
        "https://example.test/releases",
        "https://example.test/releases/?token=secret",
        "https://example.test/releases/#x",
    ] {
        assert!(matches!(
            BootstrapPolicy::from_pins(&key, "0.1.0", Some(url)),
            Err(InstallError::InvalidPolicy)
        ));
    }
    assert!(
        BootstrapPolicy::from_pins(&key, "0.1.0", Some("https://example.test/releases/")).is_ok()
    );
    assert!(BootstrapPolicy::from_pins("bad", "0.1.0", None).is_err());
    assert!(BootstrapPolicy::from_pins(&key, "latest", None).is_err());
}

#[test]
fn download_rejects_plain_http_without_request() {
    use roxiproxy_installer::adapters::fetch_payload;
    let dir = tempfile::tempdir().unwrap();
    // Agent must enforce HTTPS even when called directly outside validated policy.
    let url = url::Url::parse("http://127.0.0.1:1/").unwrap();
    assert!(matches!(
        fetch_payload(&url, dir.path()),
        Err(InstallError::DownloadFailed)
    ));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn managed_activation_switches_atomically_and_can_restore_pointer() {
    use roxiproxy_installer::{
        adapters::{stage_version, switch_current},
        models::{active_version, verify_managed_version},
    };
    let f = Fixture::new();
    let old = f.release("0.1.0");
    f.install(&old);
    let next = f.release("0.2.0");
    let (_, policy) = bootstrap_fixture(&f);
    let versions = f.paths.data.join("versions");
    stage_version(&versions, &versions.join("0.2.0"), &next).unwrap();
    let a = std::path::Path::new("versions/0.1.0");
    let b = std::path::Path::new("versions/0.2.0");
    switch_current(&f.paths.data, a, b).unwrap();
    assert_eq!(active_version(&f.paths).unwrap().to_string(), "0.2.0");
    verify_managed_version(&f.paths, &policy.trust, &"0.2.0".parse().unwrap()).unwrap();
    assert!(switch_current(&f.paths.data, a, b).is_err());
    switch_current(&f.paths.data, b, a).unwrap();
    assert_eq!(active_version(&f.paths).unwrap().to_string(), "0.1.0");
    assert!(versions.join("0.2.0").exists());
    assert_eq!(
        fs::read(f.paths.bin.join("roxiproxy")).unwrap(),
        old.artifacts()[0].bytes()
    );
}

#[test]
fn repair_quarantines_corrupt_version_and_preserves_signed_bytes() {
    use roxiproxy_installer::adapters::repair_version;
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    fs::write(f.version().join("roxiproxy"), b"broken").unwrap();
    let backup = repair_version(&f.paths.data.join("versions"), &release)
        .unwrap()
        .unwrap();
    assert_eq!(fs::read(backup.join("roxiproxy")).unwrap(), b"broken");
    assert_eq!(
        fs::read(f.paths.bin.join("roxiproxy")).unwrap(),
        release.artifacts()[0].bytes()
    );
    assert!(
        repair_version(&f.paths.data.join("versions"), &release)
            .unwrap()
            .is_none()
    );
}

#[test]
fn repair_missing_version_and_reject_symlink_destination() {
    use roxiproxy_installer::adapters::repair_version;
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    fs::remove_dir_all(f.version()).unwrap();
    assert!(
        repair_version(&f.paths.data.join("versions"), &release)
            .unwrap()
            .is_none()
    );
    fs::remove_dir_all(f.version()).unwrap();
    symlink(&f.payload, f.version()).unwrap();
    assert!(matches!(
        repair_version(&f.paths.data.join("versions"), &release),
        Err(InstallError::VersionConflict)
    ));
    assert!(f.payload.join("release.json").exists());
}

#[test]
fn managed_release_rejects_foreign_current_and_tampered_old_release() {
    use roxiproxy_installer::models::{active_version, verify_managed_version};
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    let (_, policy) = bootstrap_fixture(&f);
    fs::write(f.version().join("roxiproxy"), b"broken").unwrap();
    assert!(verify_managed_version(&f.paths, &policy.trust, &"0.1.0".parse().unwrap()).is_err());
    fs::remove_file(f.current()).unwrap();
    symlink("../versions/0.1.0", f.current()).unwrap();
    assert!(matches!(
        active_version(&f.paths),
        Err(InstallError::VersionConflict)
    ));
}

#[test]
fn generated_unit_is_create_only_and_rejects_modified_file() {
    use roxiproxy_installer::adapters::systemd::{create_unit, render_unit, unit_matches};
    let f = Fixture::new();
    let (paths, _) = bootstrap_fixture(&f);
    let content = render_unit(&paths).unwrap();
    assert!(content.contains("NoNewPrivileges=yes"));
    assert!(content.contains("UMask=0077"));
    assert!(content.contains("ExecStart="));
    let unit = paths.user_service_file();
    assert!(create_unit(&unit, &content).unwrap());
    assert!(!create_unit(&unit, &content).unwrap());
    assert!(unit_matches(&unit, &content).unwrap());
    fs::write(&unit, "foreign unit").unwrap();
    assert!(matches!(
        create_unit(&unit, &content),
        Err(InstallError::ServiceConflict)
    ));
    assert_eq!(fs::read_to_string(unit).unwrap(), "foreign unit");
}

#[tokio::test]
async fn service_requires_consent_before_touching_filesystem() {
    use roxiproxy_installer::{actions::manage_service, dto::ServiceOperation};
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    let install = roxiproxy_installer::models::InstallPaths {
        data: paths.data_dir().into(),
        bin: paths.bin_dir().into(),
        external_bins: vec![],
    };
    assert!(matches!(
        manage_service(&paths, &install, &policy, ServiceOperation::Start, false).await,
        Err(InstallError::ConsentRequired)
    ));
    assert!(!install.data.exists());
}

#[tokio::test]
async fn lifecycle_rejects_downgrade_and_wrong_repair_before_systemd() {
    use roxiproxy_installer::actions::{ActivationOperation, activate_version};
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    let install = roxiproxy_installer::models::InstallPaths {
        data: paths.data_dir().into(),
        bin: paths.bin_dir().into(),
        external_bins: vec![],
    };
    let release = f.release("0.2.0");
    install_core(&install, &release).unwrap();
    assert!(matches!(
        activate_version(
            &paths,
            &install,
            &policy.trust,
            ActivationOperation::Update(&f.payload)
        )
        .await,
        Err(InstallError::DowngradeForbidden)
    ));
    assert!(matches!(
        activate_version(
            &paths,
            &install,
            &policy.trust,
            ActivationOperation::Repair(&f.payload)
        )
        .await,
        Err(InstallError::VersionConflict)
    ));
    assert!(matches!(
        activate_version(
            &paths,
            &install,
            &policy.trust,
            ActivationOperation::Rollback("0.3.0".parse().unwrap())
        )
        .await,
        Err(InstallError::DowngradeForbidden)
    ));
    assert!(!paths.user_service_file().exists());
}

#[test]
fn activation_journal_is_private_durable_and_create_only() {
    use roxiproxy_installer::{
        adapters::{clear_intent, read_intent, write_intent},
        models::{ActivationIntent, ActivationKind},
    };
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    let intent = ActivationIntent {
        schema_version: 1,
        kind: ActivationKind::Switch,
        previous: "0.1.0".into(),
        target: "0.2.0".into(),
        key_id: "ab".repeat(32),
    };
    write_intent(&f.paths.data, &intent).unwrap();
    assert_eq!(read_intent(&f.paths.data).unwrap(), Some(intent.clone()));
    assert_eq!(
        fs::metadata(f.paths.data.join("activation.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(matches!(
        write_intent(&f.paths.data, &intent),
        Err(InstallError::RecoveryRequired)
    ));
    let mut other = intent.clone();
    other.target = "0.3.0".into();
    assert!(matches!(
        clear_intent(&f.paths.data, &other),
        Err(InstallError::InvalidJournal)
    ));
    assert!(matches!(
        install_core(&f.paths, &release),
        Err(InstallError::RecoveryRequired)
    ));
    clear_intent(&f.paths.data, &intent).unwrap();
    assert!(read_intent(&f.paths.data).unwrap().is_none());
}

#[test]
fn activation_journal_rejects_bad_schema_path_and_symlink() {
    use roxiproxy_installer::{
        adapters::{read_intent, write_intent},
        models::{ActivationIntent, ActivationKind},
    };
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    let mut intent = ActivationIntent {
        schema_version: 2,
        kind: ActivationKind::Switch,
        previous: "0.1.0".into(),
        target: "0.2.0".into(),
        key_id: "ab".repeat(32),
    };
    assert!(matches!(
        write_intent(&f.paths.data, &intent),
        Err(InstallError::InvalidJournal)
    ));
    intent.schema_version = 1;
    intent.target = "../0.2.0".into();
    assert!(matches!(
        write_intent(&f.paths.data, &intent),
        Err(InstallError::InvalidJournal)
    ));
    symlink(
        f.payload.join("release.json"),
        f.paths.data.join("activation.json"),
    )
    .unwrap();
    assert!(matches!(
        read_intent(&f.paths.data),
        Err(InstallError::InvalidJournal)
    ));
}

#[tokio::test]
async fn bootstrap_reports_pending_even_when_version_exists() {
    use roxiproxy_installer::{
        actions::discover_bootstrap,
        adapters::write_intent,
        dto::BootstrapState,
        models::{ActivationIntent, ActivationKind},
    };
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    let (paths, _) = bootstrap_fixture(&f);
    write_intent(
        &f.paths.data,
        &ActivationIntent {
            schema_version: 1,
            kind: ActivationKind::Switch,
            previous: "0.1.0".into(),
            target: "0.2.0".into(),
            key_id: "ab".repeat(32),
        },
    )
    .unwrap();
    let result = discover_bootstrap(&paths, &f.paths).await.unwrap();
    assert_eq!(result.state, BootstrapState::RecoveryRequired);
    assert!(!result.can_install);
}

#[test]
fn orphan_cleanup_only_removes_recognized_safe_scratch() {
    use roxiproxy_installer::adapters::clean_orphans;
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    let versions = f.paths.data.join("versions");
    let scratch = versions.join(".stage-Abc123");
    fs::create_dir(&scratch).unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
    let file = scratch.join("release.json");
    fs::write(&file, b"partial").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let unsafe_dir = versions.join(".stage-Abc124");
    fs::create_dir(&unsafe_dir).unwrap();
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(f.version().join("roxiproxy"), unsafe_dir.join("roxiproxy")).unwrap();
    let unknown = versions.join(".stage-Abc125");
    fs::create_dir(&unknown).unwrap();
    fs::set_permissions(&unknown, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(unknown.join("user-file"), b"keep").unwrap();
    let quarantine = versions.join(".repair-Abc123");
    fs::create_dir(&quarantine).unwrap();
    assert_eq!(clean_orphans(&f.paths.data).unwrap(), (1, 2));
    assert!(!scratch.exists());
    assert!(unsafe_dir.exists() && unknown.exists() && quarantine.exists() && f.version().exists());
}

#[tokio::test]
async fn recovery_rejects_foreign_key_before_service_access() {
    use roxiproxy_installer::{
        actions::recover_activation,
        adapters::write_intent,
        models::{ActivationIntent, ActivationKind},
    };
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    let install = roxiproxy_installer::models::InstallPaths {
        data: paths.data_dir().into(),
        bin: paths.bin_dir().into(),
        external_bins: vec![],
    };
    let release = f.release("0.1.0");
    install_core(&install, &release).unwrap();
    let intent = ActivationIntent {
        schema_version: 1,
        kind: ActivationKind::Switch,
        previous: "0.1.0".into(),
        target: "0.2.0".into(),
        key_id: "00".repeat(32),
    };
    write_intent(&install.data, &intent).unwrap();
    assert!(matches!(
        recover_activation(&paths, &install, &policy.trust).await,
        Err(InstallError::InvalidJournal)
    ));
    assert!(install.data.join("activation.json").exists());
    assert!(!paths.user_service_file().exists());
}

#[tokio::test]
async fn uninstall_requires_consent_without_filesystem_mutation() {
    use roxiproxy_installer::actions::uninstall_core;
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    let install = roxiproxy_installer::models::InstallPaths {
        data: paths.data_dir().into(),
        bin: paths.bin_dir().into(),
        external_bins: vec![],
    };
    assert!(matches!(
        uninstall_core(&paths, &install, &policy.trust, false).await,
        Err(InstallError::ConsentRequired)
    ));
    assert!(!install.data.exists());
}

#[tokio::test]
async fn uninstall_rejects_unmanaged_entrypoint_before_touching_service() {
    use roxiproxy_installer::actions::uninstall_core;
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    let install = roxiproxy_installer::models::InstallPaths {
        data: paths.data_dir().into(),
        bin: paths.bin_dir().into(),
        external_bins: vec![],
    };
    let release = f.release("0.1.0");
    install_core(&install, &release).unwrap();
    fs::remove_file(install.bin.join("roxiproxy")).unwrap();
    fs::write(install.bin.join("roxiproxy"), b"foreign package").unwrap();
    assert!(matches!(
        uninstall_core(&paths, &install, &policy.trust, true).await,
        Err(InstallError::Conflict(_))
    ));
    assert_eq!(
        fs::read(install.bin.join("roxiproxy")).unwrap(),
        b"foreign package"
    );
    assert!(install.data.join("current").exists());
}

#[tokio::test]
async fn uninstall_pending_activation_fails_closed() {
    use roxiproxy_installer::{
        actions::uninstall_core,
        adapters::write_intent,
        models::{ActivationIntent, ActivationKind},
    };
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    let install = roxiproxy_installer::models::InstallPaths {
        data: paths.data_dir().into(),
        bin: paths.bin_dir().into(),
        external_bins: vec![],
    };
    let release = f.release("0.1.0");
    install_core(&install, &release).unwrap();
    write_intent(
        &install.data,
        &ActivationIntent {
            schema_version: 1,
            kind: ActivationKind::Switch,
            previous: "0.1.0".into(),
            target: "0.2.0".into(),
            key_id: policy.trust.key_id(),
        },
    )
    .unwrap();
    assert!(matches!(
        uninstall_core(&paths, &install, &policy.trust, true).await,
        Err(InstallError::RecoveryRequired)
    ));
    assert!(install.data.join("activation.json").exists());
    assert!(install.data.join("current").exists());
}

#[test]
fn remove_version_rejects_tampered_files_and_only_removes_verified_content() {
    use roxiproxy_installer::adapters::remove_verified_version;
    let f = Fixture::new();
    let release = f.release("0.1.0");
    f.install(&release);
    let versions = f.paths.data.join("versions");
    let extra = f.version().join("unknown");
    fs::write(&extra, b"preserve").unwrap();
    assert!(matches!(
        remove_verified_version(&versions, &release),
        Err(InstallError::VersionConflict)
    ));
    assert_eq!(fs::read(&extra).unwrap(), b"preserve");
    fs::remove_file(extra).unwrap();
    remove_verified_version(&versions, &release).unwrap();
    assert!(!f.version().exists());
}

#[test]
fn installation_plan_verifies_bundle_without_writes() {
    use roxiproxy_installer::actions::plan_installation;
    let f = Fixture::new();
    let (_, policy) = bootstrap_fixture(&f);
    let release = f.release("0.1.0");
    let plan = plan_installation(&f.payload, &policy).unwrap();
    assert_eq!(plan.source, "bundled");
    assert_eq!(plan.version, "0.1.0");
    assert_eq!(
        plan.payload_bytes,
        Some(
            release
                .artifacts()
                .iter()
                .map(|a| a.bytes().len() as u64)
                .sum::<u64>()
                + release.manifest_bytes().len() as u64
                + release.signature_bytes().len() as u64
        )
    );
    assert!(!f.paths.data.exists());
}

#[test]
fn installation_plan_missing_bundle_only_offers_pinned_online() {
    use roxiproxy_installer::{actions::plan_installation, models::BootstrapPolicy};
    let f = Fixture::new();
    let (_, policy) = bootstrap_fixture(&f);
    let absent = f._root.path().join("absent");
    let plan = plan_installation(&absent, &policy).unwrap();
    assert_eq!(plan.source, "unavailable");
    assert_eq!(plan.detail, Some("PAYLOAD_UNAVAILABLE"));
    let online = BootstrapPolicy::from_pins(
        &hex::encode(f.key.public_key().as_ref()),
        "0.1.0",
        Some("https://example.invalid/releases/"),
    )
    .unwrap();
    let plan = plan_installation(&absent, &online).unwrap();
    assert_eq!(plan.source, "online");
    assert!(plan.payload_bytes.is_none());
    assert!(!absent.exists() && !f.paths.data.exists());
}

#[test]
fn installation_plan_corrupt_present_bundle_blocks_online() {
    use roxiproxy_installer::{actions::plan_installation, models::BootstrapPolicy};
    let f = Fixture::new();
    f.release("0.1.0");
    let policy = BootstrapPolicy::from_pins(
        &hex::encode(f.key.public_key().as_ref()),
        "0.1.0",
        Some("https://example.invalid/releases/"),
    )
    .unwrap();
    fs::write(f.payload.join("release.sig"), "broken").unwrap();
    let plan = plan_installation(&f.payload, &policy).unwrap();
    assert_eq!(plan.source, "unavailable");
    assert!(plan.detail.is_some());
    assert!(!f.paths.data.exists());
}

#[tokio::test]
async fn actual_install_progress_is_ordered_and_does_not_claim_service_readiness() {
    use roxiproxy_installer::actions::bootstrap_install_with_progress;
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    f.release("0.1.0");
    let mut stages = Vec::new();
    let report = bootstrap_install_with_progress(
        &paths,
        &f.paths,
        &f.payload,
        &policy,
        true,
        true,
        |stage| stages.push(stage),
    )
    .await
    .unwrap();
    assert_eq!(
        report.state,
        roxiproxy_installer::dto::BootstrapState::Installed
    );
    assert_eq!(
        stages,
        [
            "discovering",
            "bundled_payload",
            "verifying",
            "installing",
            "installed"
        ]
    );
}

#[tokio::test]
async fn actual_failed_verification_never_emits_installation_success() {
    use roxiproxy_installer::actions::bootstrap_install_with_progress;
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    f.release("0.1.0");
    fs::write(f.payload.join("release.sig"), "broken").unwrap();
    let mut stages = Vec::new();
    let result = bootstrap_install_with_progress(
        &paths,
        &f.paths,
        &f.payload,
        &policy,
        true,
        true,
        |stage| stages.push(stage),
    )
    .await;
    assert!(matches!(result, Err(InstallError::Release(_))));
    assert_eq!(stages, ["discovering", "bundled_payload", "verifying"]);
    assert!(!f.paths.data.exists());
}

#[tokio::test]
async fn service_status_blocks_recovery_and_missing_without_service_access() {
    use roxiproxy_installer::{actions::inspect_managed_service, dto::BootstrapState};
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    for state in [
        BootstrapState::Missing,
        BootstrapState::RecoveryRequired,
        BootstrapState::UnsafeRuntime,
        BootstrapState::Conflict,
    ] {
        let status = inspect_managed_service(&paths, &f.paths, state, Some(&policy)).await;
        assert!(status.actions.is_empty());
        assert_eq!(status.detail, Some("CORE_STATE_BLOCKED"));
    }
    assert!(!f.paths.data.exists());
}

#[tokio::test]
async fn service_status_rejects_foreign_unit_without_mutation() {
    use roxiproxy_installer::{actions::inspect_managed_service, dto::BootstrapState};
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    let unit = paths.user_service_file();
    fs::create_dir_all(unit.parent().unwrap()).unwrap();
    fs::write(&unit, "foreign unit").unwrap();
    let status = inspect_managed_service(
        &paths,
        &f.paths,
        BootstrapState::InstalledUnverified,
        Some(&policy),
    )
    .await;
    assert_eq!(status.ownership, "foreign");
    assert!(status.actions.is_empty());
    assert_eq!(fs::read_to_string(unit).unwrap(), "foreign unit");
}

#[tokio::test]
async fn maintenance_preflight_blocks_missing_and_foreign_units() {
    use roxiproxy_installer::{actions::plan_maintenance, dto::BootstrapState};
    let f = Fixture::new();
    let (paths, policy) = bootstrap_fixture(&f);
    let release = f.release("0.1.0");
    install_core(&f.paths, &release).unwrap();
    let plan = plan_maintenance(
        &paths,
        &f.paths,
        BootstrapState::Missing,
        &policy,
        &f.payload,
    )
    .await;
    assert!(
        !plan.repair_available
            && plan.update_version.is_none()
            && plan.rollback_versions.is_empty()
            && plan.recovery_version.is_none()
    );
    let unit = paths.user_service_file();
    fs::create_dir_all(unit.parent().unwrap()).unwrap();
    fs::write(&unit, "foreign unit").unwrap();
    let plan = plan_maintenance(
        &paths,
        &f.paths,
        BootstrapState::InstalledUnverified,
        &policy,
        &f.payload,
    )
    .await;
    assert!(
        !plan.repair_available
            && plan.update_version.is_none()
            && plan.rollback_versions.is_empty()
            && plan.recovery_version.is_none()
    );
    assert_eq!(fs::read_to_string(unit).unwrap(), "foreign unit");
}
