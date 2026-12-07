use super::{
    activate_version::{ActivationOperation, activate_with_service},
    lifecycle_service::{prepare_unit, start_owned, stop_owned, wait_ready},
    recover_activation::recover_with_service,
};
use crate::{
    actions::install_core,
    adapters::{
        self,
        systemd::{self, ServiceTarget},
    },
    errors::InstallError,
    models::{InstallPaths, active_version},
};
use ring::{
    digest,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use roxiproxy_core::paths::{AppPaths, XdgEnvironment};
use roxiproxy_release::{
    actions::verify_release,
    dto::{ArtifactEntry, ReleaseManifest},
    models::TrustPolicy,
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

struct UnitGuard {
    name: String,
    file: PathBuf,
}
impl Drop for UnitGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new("/usr/bin/systemctl")
            .args(["--user", "stop", &self.name])
            .output();
        let _ = std::process::Command::new("/usr/bin/systemctl")
            .args(["--user", "reset-failed", &self.name])
            .output();
        let _ = std::process::Command::new("/usr/bin/systemctl")
            .args(["--user", "disable", "--runtime", &self.name])
            .output();
        let _ = std::process::Command::new("/usr/bin/systemctl")
            .args(["--user", "disable", &self.name])
            .output();
        let _ = fs::remove_file(&self.file);
        let _ = std::process::Command::new("/usr/bin/systemctl")
            .args(["--user", "daemon-reload"])
            .output();
    }
}

fn bundle(
    root: &Path,
    version: &str,
    cli: &Path,
    daemon: &Path,
    key: &Ed25519KeyPair,
) -> (PathBuf, TrustPolicy) {
    let dir = root.join(format!("payload-{version}"));
    fs::create_dir(&dir).unwrap();
    let policy = TrustPolicy {
        public_key: key.public_key().as_ref().try_into().unwrap(),
        expected_version: version.parse().unwrap(),
        expected_target: "linux-x86_64".into(),
        ipc_min: 1,
        ipc_max: 2,
    };
    let mut artifacts = Vec::new();
    for (name, source) in [("roxiproxy", cli), ("roxiproxy-daemon", daemon)] {
        let bytes = fs::read(source).unwrap();
        fs::write(dir.join(name), &bytes).unwrap();
        artifacts.push(ArtifactEntry {
            name: name.into(),
            size: bytes.len() as u64,
            sha256: hex::encode(digest::digest(&digest::SHA256, &bytes)),
        });
    }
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
    let bytes = serde_json::to_vec(&manifest).unwrap();
    fs::write(dir.join("release.json"), &bytes).unwrap();
    fs::write(dir.join("release.sig"), hex::encode(key.sign(&bytes))).unwrap();
    (dir, policy)
}

#[tokio::test]
#[ignore = "requires explicitly supplied two real native builds and a real systemd user manager"]
async fn real_isolated_service_activation_recovery() {
    let first =
        PathBuf::from(std::env::var_os("ROXI_TEST_V1_DIR").expect("first binary directory"));
    let second =
        PathBuf::from(std::env::var_os("ROXI_TEST_V2_DIR").expect("second binary directory"));
    let root = tempfile::Builder::new()
        .prefix("roxiproxy-rp0204-")
        .tempdir()
        .unwrap();
    let home = root.path().join("home");
    let runtime = root.path().join("runtime");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let paths = AppPaths::from_environment(XdgEnvironment {
        home: Some(home),
        runtime_dir: Some(runtime),
        ..Default::default()
    })
    .unwrap();
    let install = InstallPaths {
        data: paths.data_dir().into(),
        bin: paths.bin_dir().into(),
        external_bins: vec![],
    };
    let name = format!(
        "{}.service",
        root.path().file_name().unwrap().to_str().unwrap()
    );
    let persistent = std::env::var("ROXI_TEST_PERSISTENT_UNIT").as_deref() == Ok("1");
    let unit_dir = if persistent {
        PathBuf::from(std::env::var_os("XDG_CONFIG_HOME").expect("explicit user config home"))
            .join("systemd/user")
    } else {
        PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap()).join("systemd/user")
    };
    assert!(unit_dir.is_dir());
    let file = unit_dir.join(&name);
    let wants = unit_dir.join("default.target.wants").join(&name);
    assert!(!wants.exists());
    assert!(!file.exists());
    let service = ServiceTarget::test(name.clone(), file.clone());
    let _guard = UnitGuard {
        name,
        file: file.clone(),
    };
    let key = Ed25519KeyPair::from_pkcs8(
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    let (b1, p1) = bundle(
        root.path(),
        "0.1.0",
        &first.join("roxiproxy"),
        &first.join("roxiproxy-daemon"),
        &key,
    );
    let (b2, p2) = bundle(
        root.path(),
        "0.1.1",
        &second.join("roxiproxy"),
        &second.join("roxiproxy-daemon"),
        &key,
    );
    let (bad, pbad) = bundle(
        root.path(),
        "0.1.2",
        &second.join("roxiproxy"),
        Path::new("/usr/bin/false"),
        &key,
    );
    let release = verify_release(&b1, &p1).unwrap();
    install_core(&install, &release).unwrap();
    let unit = systemd::render_unit(&paths).unwrap();
    prepare_unit(&service, &paths, &file, &unit).await.unwrap();
    start_owned(&service, &paths, &file, &unit).await.unwrap();
    wait_ready(&service, &paths, &file, &unit, &p1.expected_version)
        .await
        .unwrap();
    println!(
        "Actual 0.1.0 started, PID {}",
        service.inspect().await.unwrap().pid
    );
    let config = paths.config_file();
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    let config_bytes = b"schema_version = 1\nlog_level = 'info'\nipc_timeout_ms = 3000\n";
    fs::write(&config, config_bytes).unwrap();
    let policy = crate::models::BootstrapPolicy {
        trust: p1.clone(),
        download_base: None,
    };
    use super::manage_service::manage_with_service;
    use crate::dto::ServiceOperation;
    let enabled = manage_with_service(
        &paths,
        &install,
        &policy,
        ServiceOperation::Enable,
        true,
        &service,
    )
    .await
    .unwrap();
    assert!(enabled.enabled && enabled.ready);
    assert!(
        fs::symlink_metadata(&wants)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    println!("Enable symlink verified: persistent={persistent}");
    let disabled = manage_with_service(
        &paths,
        &install,
        &policy,
        ServiceOperation::Disable,
        true,
        &service,
    )
    .await
    .unwrap();
    assert!(!disabled.enabled && disabled.ready);
    assert!(fs::symlink_metadata(&wants).is_err());
    let restarted = manage_with_service(
        &paths,
        &install,
        &policy,
        ServiceOperation::Restart,
        true,
        &service,
    )
    .await
    .unwrap();
    assert!(restarted.ready && !restarted.enabled);
    println!("Actual runtime enable/disable, restart preserves disabled preference");
    use super::plan_maintenance::plan_with_service;
    use crate::dto::BootstrapState;
    let policy2 = crate::models::BootstrapPolicy {
        trust: p2.clone(),
        download_base: None,
    };
    let plan = plan_with_service(
        &paths,
        &install,
        BootstrapState::Ready,
        &policy2,
        &b2,
        &service,
    )
    .await;
    assert_eq!(plan.update_version.as_deref(), Some("0.1.1"));
    assert!(!plan.repair_available);
    println!(
        "Actual signed update plan: {}",
        serde_json::to_string(&plan).unwrap()
    );
    let updated = activate_with_service(
        &paths,
        &install,
        &p2,
        ActivationOperation::Update(&b2),
        &service,
    )
    .await
    .unwrap();
    assert!(updated.ready);
    assert_eq!(updated.version, "0.1.1");
    assert!(!service.enabled().await.unwrap());
    println!(
        "Actual update 0.1.1 ready, PID {}",
        service.inspect().await.unwrap().pid
    );
    let plan = plan_with_service(
        &paths,
        &install,
        BootstrapState::Ready,
        &policy2,
        &b2,
        &service,
    )
    .await;
    assert!(plan.repair_available);
    assert_eq!(plan.rollback_versions, ["0.1.0"]);
    println!(
        "Actual signed rollback plan: {}",
        serde_json::to_string(&plan).unwrap()
    );
    let failed = activate_with_service(
        &paths,
        &install,
        &pbad,
        ActivationOperation::Update(&bad),
        &service,
    )
    .await;
    assert!(
        matches!(failed, Err(InstallError::ActivationRolledBack)),
        "{failed:?}"
    );
    assert_eq!(active_version(&install).unwrap(), p2.expected_version);
    println!(
        "Actual failed startup restored 0.1.1, PID {}",
        service.inspect().await.unwrap().pid
    );
    let rollback = activate_with_service(
        &paths,
        &install,
        &p2,
        ActivationOperation::Rollback(p1.expected_version.clone()),
        &service,
    )
    .await
    .unwrap();
    assert!(rollback.ready);
    assert_eq!(rollback.version, "0.1.0");
    // Spawn the actual activation action in another process and kill it after the
    // fsynced pointer switch, while it still owns the install lock.
    let marker = root.path().join("crash-boundary");
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "actions::lifecycle_acceptance::crash_child",
            "--ignored",
            "--nocapture",
        ])
        .env(
            "ROXI_TEST_CRASH_HOME",
            paths.bin_dir().parent().unwrap().parent().unwrap(),
        )
        .env(
            "ROXI_TEST_CRASH_RUNTIME",
            paths.runtime_dir().unwrap().parent().unwrap(),
        )
        .env("ROXI_TEST_CRASH_UNIT", file.file_name().unwrap())
        .env("ROXI_TEST_CRASH_FILE", &file)
        .env("ROXI_TEST_CRASH_BUNDLE", &b2)
        .env("ROXI_TEST_CRASH_KEY", hex::encode(p2.public_key))
        .env("ROXI_TEST_CRASH_MARKER", &marker)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        while !marker.exists() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "crash child exited early"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(active_version(&install).unwrap(), p2.expected_version);
    assert!(matches!(
        adapters::InstallLock::acquire(&install.data.join("install.lock")),
        Err(InstallError::Busy)
    ));
    child.start_kill().unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(child.wait().await.unwrap().signal(), Some(9));
    assert!(adapters::pending_activation(&install.data).unwrap());
    println!("Actual SIGKILL at durable pointer-switch boundary; lock released");
    // A login-style standalone systemd start must be skipped when the journal remains
    // and there is no cooperating lifecycle lock holder.
    let unrelated = adapters::InstallLock::acquire(&install.data.join("install.lock")).unwrap();
    service.start().await.unwrap();
    let blocked = service.inspect().await.unwrap();
    assert_eq!(blocked.pid, 0);
    assert_eq!(blocked.active, "inactive");
    assert!(!paths.socket_file().unwrap().exists());
    drop(unrelated);
    println!(
        "Actual standalone startup blocked by pending journal even with unrelated installer lock"
    );
    let plan = plan_with_service(
        &paths,
        &install,
        BootstrapState::RecoveryRequired,
        &policy2,
        &b2,
        &service,
    )
    .await;
    assert_eq!(plan.recovery_version.as_deref(), Some("0.1.0"));
    assert!(!plan.repair_available && plan.rollback_versions.is_empty());
    println!(
        "Actual interrupted transaction recovery plan: {}",
        serde_json::to_string(&plan).unwrap()
    );
    let recovered = recover_with_service(&paths, &install, &p2, &service)
        .await
        .unwrap();
    assert!(recovered.ready);
    assert_eq!(recovered.version.as_deref(), Some("0.1.0"));
    assert!(!adapters::pending_activation(&install.data).unwrap());
    println!("Interrupted pointer-switch recovery restored 0.1.0");
    stop_owned(&service, &file, &unit).await.unwrap();
    let active = install.data.join("versions/0.1.0/roxiproxy");
    fs::write(&active, b"broken").unwrap();
    fs::remove_file(install.bin.join("roxiproxy")).unwrap();
    let plan = plan_with_service(
        &paths,
        &install,
        BootstrapState::InstalledUnverified,
        &policy,
        &b1,
        &service,
    )
    .await;
    assert!(
        plan.repair_available && plan.update_version.is_none() && plan.rollback_versions.is_empty()
    );
    println!(
        "Actual corrupt release repair plan: {}",
        serde_json::to_string(&plan).unwrap()
    );
    let repaired = activate_with_service(
        &paths,
        &install,
        &p1,
        ActivationOperation::Repair(&b1),
        &service,
    )
    .await
    .unwrap();
    assert!(repaired.ready);
    assert_eq!(
        fs::read(repaired.quarantine.unwrap().join("roxiproxy")).unwrap(),
        b"broken"
    );
    assert_eq!(fs::read(&config).unwrap(), config_bytes);
    assert!(!adapters::pending_activation(&install.data).unwrap());
    println!("Actual repair restored 0.1.0, preserved quarantine and configuration");
    stop_owned(&service, &file, &unit).await.unwrap();
    assert!(!paths.socket_file().unwrap().exists());
    let provider = install.data.join("providers");
    fs::create_dir(&provider).unwrap();
    fs::write(provider.join("user-data"), b"keep").unwrap();
    let foreign = install.data.join("versions/9.9.9");
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("unknown"), b"keep").unwrap();
    let uninstalled =
        super::uninstall_core::uninstall_with_service(&paths, &install, &p1, true, &service)
            .await
            .unwrap();
    assert_eq!(uninstalled.state, "uninstalled");
    assert_eq!(
        uninstalled.removed_versions,
        vec!["0.1.0", "0.1.1", "0.1.2"]
    );
    assert!(!file.exists() && !install.data.join("current").exists());
    assert!(
        !install.bin.join("roxiproxy").exists() && !install.bin.join("roxiproxy-daemon").exists()
    );
    assert_eq!(fs::read(&config).unwrap(), config_bytes);
    assert_eq!(fs::read(provider.join("user-data")).unwrap(), b"keep");
    assert!(foreign.join("unknown").exists());
    assert!(service.inspect().await.unwrap().absent());
    let repeated =
        super::uninstall_core::uninstall_with_service(&paths, &install, &p1, true, &service)
            .await
            .unwrap();
    assert_eq!(repeated.state, "not_installed");
    println!(
        "Actual uninstall removed signed versions/unit, preserved settings/providers/unknown/quarantine; repeat safe"
    );
    let reinstalled = install_core(&install, &verify_release(&b1, &p1).unwrap()).unwrap();
    assert_eq!(reinstalled.state, "installed");
    let started = manage_with_service(
        &paths,
        &install,
        &policy,
        ServiceOperation::Start,
        true,
        &service,
    )
    .await
    .unwrap();
    assert!(started.ready && !started.enabled);
    let final_removed =
        super::uninstall_core::uninstall_with_service(&paths, &install, &p1, true, &service)
            .await
            .unwrap();
    assert_eq!(final_removed.state, "uninstalled");
    println!("Actual reinstall and uninstall of running managed service passed");
}

#[tokio::test]
#[ignore = "child process for explicitly invoked isolated lifecycle acceptance"]
async fn crash_child() {
    let get =
        |name| PathBuf::from(std::env::var_os(name).expect("isolated crash child parameters"));
    let paths = AppPaths::from_environment(XdgEnvironment {
        home: Some(get("ROXI_TEST_CRASH_HOME")),
        runtime_dir: Some(get("ROXI_TEST_CRASH_RUNTIME")),
        ..Default::default()
    })
    .unwrap();
    let install = InstallPaths {
        data: paths.data_dir().into(),
        bin: paths.bin_dir().into(),
        external_bins: vec![],
    };
    let name = std::env::var("ROXI_TEST_CRASH_UNIT").unwrap();
    let service = ServiceTarget::test(name, get("ROXI_TEST_CRASH_FILE"))
        .with_crash_boundary(get("ROXI_TEST_CRASH_MARKER"));
    let policy = TrustPolicy {
        public_key: hex::decode(std::env::var("ROXI_TEST_CRASH_KEY").unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        expected_version: "0.1.1".parse().unwrap(),
        expected_target: "linux-x86_64".into(),
        ipc_min: 1,
        ipc_max: 2,
    };
    let bundle = get("ROXI_TEST_CRASH_BUNDLE");
    let result = activate_with_service(
        &paths,
        &install,
        &policy,
        ActivationOperation::Update(&bundle),
        &service,
    )
    .await;
    panic!("crash boundary unexpectedly returned: {result:?}");
}

#[tokio::test]
#[ignore = "requires actual native binaries and a real systemd user manager"]
async fn real_isolated_service_status() {
    use super::{
        inspect_managed_service::inspect_with_service, manage_service::manage_with_service,
    };
    use crate::{
        dto::{BootstrapState, ServiceOperation},
        models::BootstrapPolicy,
    };
    let first = PathBuf::from(std::env::var_os("ROXI_TEST_V1_DIR").unwrap());
    let root = tempfile::Builder::new()
        .prefix("roxiproxy-rp0204-")
        .tempdir()
        .unwrap();
    let home = root.path().join("home");
    let runtime = root.path().join("runtime");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let paths = AppPaths::from_environment(XdgEnvironment {
        home: Some(home),
        runtime_dir: Some(runtime),
        ..Default::default()
    })
    .unwrap();
    let install = InstallPaths {
        data: paths.data_dir().into(),
        bin: paths.bin_dir().into(),
        external_bins: vec![],
    };
    let name = format!(
        "{}.service",
        root.path().file_name().unwrap().to_str().unwrap()
    );
    let file = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap())
        .join("systemd/user")
        .join(&name);
    assert!(!file.exists());
    let service = ServiceTarget::test(name.clone(), file.clone());
    let _guard = UnitGuard { name, file };
    let key = Ed25519KeyPair::from_pkcs8(
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    let (b, p) = bundle(
        root.path(),
        "0.1.0",
        &first.join("roxiproxy"),
        &first.join("roxiproxy-daemon"),
        &key,
    );
    install_core(&install, &verify_release(&b, &p).unwrap()).unwrap();
    let policy = BootstrapPolicy {
        trust: p,
        download_base: None,
    };
    let status = inspect_with_service(
        &paths,
        &install,
        BootstrapState::InstalledUnverified,
        Some(&policy),
        &service,
    )
    .await;
    assert_eq!(status.ownership, "absent");
    assert_eq!(status.actions, ["start"]);
    manage_with_service(
        &paths,
        &install,
        &policy,
        ServiceOperation::Start,
        true,
        &service,
    )
    .await
    .unwrap();
    let status = inspect_with_service(
        &paths,
        &install,
        BootstrapState::Ready,
        Some(&policy),
        &service,
    )
    .await;
    assert!(status.ready);
    assert_eq!(status.ipc_protocol, Some(2));
    assert_eq!(status.main_pid, Some(service.inspect().await.unwrap().pid));
    assert_eq!(status.actions, ["stop", "restart", "enable"]);
    println!(
        "Actual managed status: {}",
        serde_json::to_string(&status).unwrap()
    );
    let untrusted =
        inspect_with_service(&paths, &install, BootstrapState::Ready, None, &service).await;
    assert!(untrusted.ready);
    assert!(untrusted.actions.is_empty());
    manage_with_service(
        &paths,
        &install,
        &policy,
        ServiceOperation::Enable,
        true,
        &service,
    )
    .await
    .unwrap();
    let status = inspect_with_service(
        &paths,
        &install,
        BootstrapState::Ready,
        Some(&policy),
        &service,
    )
    .await;
    assert_eq!(status.enabled, Some(true));
    assert!(status.actions.contains(&"disable"));
    manage_with_service(
        &paths,
        &install,
        &policy,
        ServiceOperation::Disable,
        true,
        &service,
    )
    .await
    .unwrap();
    manage_with_service(
        &paths,
        &install,
        &policy,
        ServiceOperation::Restart,
        true,
        &service,
    )
    .await
    .unwrap();
    manage_with_service(
        &paths,
        &install,
        &policy,
        ServiceOperation::Stop,
        true,
        &service,
    )
    .await
    .unwrap();
    let status = inspect_with_service(
        &paths,
        &install,
        BootstrapState::InstalledUnverified,
        Some(&policy),
        &service,
    )
    .await;
    assert_eq!(status.active.as_deref(), Some("inactive"));
    assert_eq!(status.main_pid, None);
    assert!(!status.ready);
    assert_eq!(status.enabled, Some(false));
    assert_eq!(status.actions, ["start", "enable"]);
    println!(
        "Actual stopped status: {}",
        serde_json::to_string(&status).unwrap()
    );
    assert!(!paths.socket_file().unwrap().exists());
}
