use super::{
    filesystem::{inspect_live_binary_sha256, sha256_hex},
    state_mount::{ensure_private_state_mount, inspect_state_mount, unmount_private_state_mount},
};
use crate::{
    errors::InstallError,
    network_helper::{
        contracts::{
            ControllerFuture, HelperReadinessProbe, HelperSystemController, HelperUnitState,
            ProbeReadyRequest,
        },
        models::{NetworkHelperInstallPaths, StateMountInspection},
    },
};
use roxiproxy_ipc::{
    adapters::{network_helper_confirm_mutation_disabled_for_peer, network_helper_status_for_peer},
    dto::NetworkHelperReply,
};
use roxiproxy_release::MAX_ARTIFACT_BYTES;
use std::{
    collections::HashMap,
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    process::Command,
    time::{sleep, timeout},
};

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(15);
const READINESS_TIMEOUT: Duration = Duration::from_secs(6);
const POLL_INTERVAL: Duration = Duration::from_millis(100);

fn parse_unit_state(text: &str) -> Result<HelperUnitState, InstallError> {
    let map: HashMap<_, _> = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    let get = |key| map.get(key).copied().ok_or(InstallError::ServiceCommand);
    Ok(HelperUnitState {
        load: get("LoadState")?.to_owned(),
        active: get("ActiveState")?.to_owned(),
        fragment: get("FragmentPath")?.to_owned(),
        dropins: get("DropInPaths")?.to_owned(),
        reload: get("NeedDaemonReload")?.to_owned(),
        pid: get("MainPID")?
            .parse()
            .map_err(|_| InstallError::ServiceCommand)?,
        unit_file_state: get("UnitFileState")?.to_owned(),
    })
}

async fn run_systemctl(user: bool, args: &[&str]) -> Result<String, InstallError> {
    let mut cmd = Command::new("/usr/bin/systemctl");
    if user {
        cmd.arg("--user");
    }
    let out = timeout(
        SYSTEMCTL_TIMEOUT,
        cmd.arg("--no-pager")
            .args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| InstallError::ServiceCommand)?
    .map_err(|_| InstallError::ServiceCommand)?;
    if !out.status.success() || out.stdout.len() > 32_768 {
        return Err(InstallError::ServiceCommand);
    }
    String::from_utf8(out.stdout).map_err(|_| InstallError::ServiceCommand)
}

async fn inspect_unit_common(user: bool, unit_name: &str) -> Result<HelperUnitState, InstallError> {
    let out = run_systemctl(
        user,
        &[
            "show",
            unit_name,
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            "-p",
            "FragmentPath",
            "-p",
            "DropInPaths",
            "-p",
            "MainPID",
            "-p",
            "NeedDaemonReload",
            "-p",
            "UnitFileState",
        ],
    )
    .await?;
    parse_unit_state(&out)
}

fn verify_live_process_exe(
    pid: u32,
    expected_uid: u32,
    live_binary: &Path,
    expected_sha256: &str,
) -> Result<(), InstallError> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|_| InstallError::ServiceNotReady)?;
    let uid_str = expected_uid.to_string();
    let uids: Vec<_> = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .ok_or(InstallError::ServiceNotReady)?
        .split_whitespace()
        .collect();
    if uids != [uid_str.as_str(); 4] {
        return Err(InstallError::ServiceNotReady);
    }

    let proc_exe = Path::new("/proc").join(pid.to_string()).join("exe");
    let exe_file = fs::File::open(&proc_exe).map_err(|_| InstallError::ServiceNotReady)?;
    let proc_meta = exe_file
        .metadata()
        .map_err(|_| InstallError::ServiceNotReady)?;
    let disk_meta = fs::symlink_metadata(live_binary).map_err(|_| InstallError::ServiceNotReady)?;
    if (proc_meta.dev(), proc_meta.ino()) != (disk_meta.dev(), disk_meta.ino())
        || proc_meta.len() > MAX_ARTIFACT_BYTES
    {
        return Err(InstallError::ServiceNotReady);
    }
    let mut bytes = Vec::with_capacity(proc_meta.len() as usize);
    exe_file
        .take(MAX_ARTIFACT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| InstallError::ServiceNotReady)?;
    if bytes.len() as u64 > MAX_ARTIFACT_BYTES || sha256_hex(&bytes) != expected_sha256 {
        return Err(InstallError::ServiceNotReady);
    }
    Ok(())
}

async fn probe_helper_ipc_via_setpriv(
    socket_path: &Path,
    expected_service_uid: u32,
    expected_pid: u32,
    peer_uid: u32,
    peer_gid: u32,
) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let out = timeout(
        Duration::from_secs(4),
        Command::new("/usr/bin/setpriv")
            .args([
                "--reuid",
                &peer_uid.to_string(),
                "--regid",
                &peer_gid.to_string(),
                "--clear-groups",
                "--no-new-privs",
            ])
            .arg(exe)
            .arg("probe-peer")
            .arg("--socket")
            .arg(socket_path)
            .args([
                "--expected-service-uid",
                &expected_service_uid.to_string(),
                "--expected-pid",
                &expected_pid.to_string(),
            ])
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await;
    let Ok(Ok(output)) = out else {
        return false;
    };
    if !output.status.success() || output.stdout.len() > 8_192 {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else {
        return false;
    };
    value["ok"] == true
        && value["data"]["routing_enabled"] == false
        && value["data"]["mutation_supported"] == false
        && value["data"]["mutation_disabled_confirmed"] == true
}

async fn poll_service_ready_common(
    user: bool,
    req: ProbeReadyRequest<'_>,
) -> Result<HelperReadinessProbe, InstallError> {
    let paths = req.paths;
    let unit_name = req.unit_name;
    let expected_service_uid = req.expected_service_uid;
    let expected_binary_sha256 = req.expected_binary_sha256;
    let prior_pid = req.prior_pid;
    let probe_peer = req.probe_peer;
    let expected_dropin = req.expected_dropin;
    let expected_unit_path = paths.service_unit_path();
    let deadline = Instant::now() + READINESS_TIMEOUT;
    loop {
        if inspect_live_binary_sha256(&paths.live_binary, expected_service_uid)?.as_deref()
            != Some(expected_binary_sha256)
        {
            return Err(InstallError::ServiceNotReady);
        }
        if let Ok(state) = inspect_unit_common(user, unit_name).await {
            let dropin_ok = match expected_dropin {
                None => state.dropins.is_empty(),
                Some(path) => {
                    let expected = path.to_str().unwrap_or("");
                    !expected.is_empty() && state.dropins == expected
                }
            };
            if state.load == "not-found" || !dropin_ok {
                return Err(InstallError::ServiceNotReady);
            }
            let unit_ok = state.load == "loaded"
                && Path::new(&state.fragment) == expected_unit_path
                && state.reload == "no"
                && dropin_ok;
            if state.active == "active"
                && state.pid > 0
                && prior_pid.is_none_or(|old| old != state.pid)
                && unit_ok
                && verify_live_process_exe(
                    state.pid,
                    expected_service_uid,
                    &paths.live_binary,
                    expected_binary_sha256,
                )
                .is_ok()
            {
                if let Some((peer_uid, peer_gid)) = probe_peer
                    && rustix::process::geteuid().as_raw() != peer_uid
                {
                    if probe_helper_ipc_via_setpriv(
                        &paths.socket_path,
                        expected_service_uid,
                        state.pid,
                        peer_uid,
                        peer_gid,
                    )
                    .await
                    {
                        return Ok(HelperReadinessProbe {
                            main_pid: state.pid,
                            binary_sha256: expected_binary_sha256.to_owned(),
                            routing_enabled: false,
                            mutation_supported: false,
                            mutation_disabled_confirmed: true,
                        });
                    }
                } else {
                    let status = network_helper_status_for_peer(
                        &paths.socket_path,
                        expected_service_uid,
                        Some(state.pid),
                        Duration::from_secs(2),
                    )
                    .await;
                    let mut_disabled = network_helper_confirm_mutation_disabled_for_peer(
                        &paths.socket_path,
                        expected_service_uid,
                        Some(state.pid),
                        Duration::from_secs(2),
                    )
                    .await;
                    if let (
                        Ok(NetworkHelperReply::Status {
                            routing_enabled,
                            mutation_supported,
                        }),
                        Ok(()),
                    ) = (status, mut_disabled)
                        && !routing_enabled
                        && !mutation_supported
                    {
                        return Ok(HelperReadinessProbe {
                            main_pid: state.pid,
                            binary_sha256: expected_binary_sha256.to_owned(),
                            routing_enabled,
                            mutation_supported,
                            mutation_disabled_confirmed: true,
                        });
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(InstallError::ServiceNotReady);
        }
        sleep(POLL_INTERVAL).await;
    }
}

/// Real host `systemd` + private bind mount controller for root execution.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostSystemdController;

impl HelperSystemController for HostSystemdController {
    fn daemon_reload(&self) -> ControllerFuture<'_, ()> {
        Box::pin(async { run_systemctl(false, &["daemon-reload"]).await.map(|_| ()) })
    }

    fn inspect_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, HelperUnitState> {
        Box::pin(async move { inspect_unit_common(false, unit_name).await })
    }

    fn enable_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
        Box::pin(async move {
            run_systemctl(false, &["enable", unit_name])
                .await
                .map(|_| ())
        })
    }

    fn disable_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
        Box::pin(async move {
            run_systemctl(false, &["disable", unit_name])
                .await
                .map(|_| ())
        })
    }

    fn start_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
        Box::pin(async move {
            let _ = run_systemctl(false, &["reset-failed", unit_name]).await;
            run_systemctl(false, &["start", unit_name])
                .await
                .map(|_| ())
        })
    }

    fn restart_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
        Box::pin(async move {
            let _ = run_systemctl(false, &["reset-failed", unit_name]).await;
            run_systemctl(false, &["restart", unit_name])
                .await
                .map(|_| ())
        })
    }

    fn stop_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
        Box::pin(async move { run_systemctl(false, &["stop", unit_name]).await.map(|_| ()) })
    }

    fn reset_failed<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
        Box::pin(async move {
            run_systemctl(false, &["reset-failed", unit_name])
                .await
                .map(|_| ())
        })
    }

    fn ensure_state_mount<'a>(
        &'a self,
        state_dir: &'a Path,
        expected_uid: u32,
    ) -> ControllerFuture<'a, StateMountInspection> {
        Box::pin(async move { ensure_private_state_mount(state_dir, expected_uid, false).await })
    }

    fn inspect_state_mount<'a>(
        &'a self,
        state_dir: &'a Path,
        expected_uid: u32,
    ) -> ControllerFuture<'a, StateMountInspection> {
        Box::pin(async move { inspect_state_mount(state_dir, expected_uid) })
    }

    fn unmount_state_mount<'a>(
        &'a self,
        state_dir: &'a Path,
        expected_uid: u32,
    ) -> ControllerFuture<'a, bool> {
        Box::pin(async move { unmount_private_state_mount(state_dir, expected_uid).await })
    }

    fn probe_service_ready<'a>(
        &'a self,
        paths: &'a NetworkHelperInstallPaths,
        unit_name: &'a str,
        expected_service_uid: u32,
        expected_binary_sha256: &'a str,
        prior_pid: Option<u32>,
        probe_peer: Option<(u32, u32)>,
    ) -> ControllerFuture<'a, HelperReadinessProbe> {
        Box::pin(async move {
            poll_service_ready_common(
                false,
                ProbeReadyRequest {
                    paths,
                    unit_name,
                    expected_service_uid,
                    expected_binary_sha256,
                    prior_pid,
                    probe_peer,
                    expected_dropin: None,
                },
            )
            .await
        })
    }

    fn probe_service_ready_with_dropin<'a>(
        &'a self,
        req: ProbeReadyRequest<'a>,
    ) -> ControllerFuture<'a, HelperReadinessProbe> {
        Box::pin(async move { poll_service_ready_common(false, req).await })
    }
}

#[cfg(test)]
pub(crate) mod test_user_controller {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    /// Real `systemctl --user` controller over an isolated `$XDG_RUNTIME_DIR/systemd/user`
    /// runtime service unit for `RP-06B.06B.03E` Part B acceptance.
    pub struct UserRuntimeSystemdController {
        pub crash_after_switch: Arc<AtomicBool>,
        pub simulated_mount_active: Arc<AtomicBool>,
    }

    impl Default for UserRuntimeSystemdController {
        fn default() -> Self {
            Self {
                crash_after_switch: Arc::new(AtomicBool::new(false)),
                simulated_mount_active: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl HelperSystemController for UserRuntimeSystemdController {
        fn daemon_reload(&self) -> ControllerFuture<'_, ()> {
            Box::pin(async { run_systemctl(true, &["daemon-reload"]).await.map(|_| ()) })
        }

        fn inspect_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, HelperUnitState> {
            Box::pin(async move {
                if !unit_name.ends_with(".service") {
                    return Ok(HelperUnitState {
                        load: "not-found".into(),
                        active: "inactive".into(),
                        fragment: String::new(),
                        dropins: String::new(),
                        reload: "no".into(),
                        pid: 0,
                        unit_file_state: String::new(),
                    });
                }
                inspect_unit_common(true, unit_name).await
            })
        }

        fn enable_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
            Box::pin(async move {
                if !unit_name.ends_with(".service") {
                    return Ok(());
                }
                run_systemctl(true, &["enable", "--runtime", unit_name])
                    .await
                    .map(|_| ())
            })
        }

        fn disable_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
            Box::pin(async move {
                if !unit_name.ends_with(".service") {
                    return Ok(());
                }
                run_systemctl(true, &["disable", "--runtime", unit_name])
                    .await
                    .map(|_| ())
            })
        }

        fn start_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
            Box::pin(async move {
                if !unit_name.ends_with(".service") {
                    return Ok(());
                }
                let _ = run_systemctl(true, &["reset-failed", unit_name]).await;
                run_systemctl(true, &["start", unit_name]).await.map(|_| ())
            })
        }

        fn restart_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
            Box::pin(async move {
                if !unit_name.ends_with(".service") {
                    return Ok(());
                }
                let _ = run_systemctl(true, &["reset-failed", unit_name]).await;
                run_systemctl(true, &["restart", unit_name])
                    .await
                    .map(|_| ())
            })
        }

        fn stop_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
            Box::pin(async move {
                if !unit_name.ends_with(".service") {
                    return Ok(());
                }
                run_systemctl(true, &["stop", unit_name]).await.map(|_| ())
            })
        }

        fn reset_failed<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
            Box::pin(async move {
                if !unit_name.ends_with(".service") {
                    return Ok(());
                }
                run_systemctl(true, &["reset-failed", unit_name])
                    .await
                    .map(|_| ())
            })
        }

        fn ensure_state_mount<'a>(
            &'a self,
            state_dir: &'a Path,
            expected_uid: u32,
        ) -> ControllerFuture<'a, StateMountInspection> {
            Box::pin(async move {
                super::super::filesystem::ensure_trusted_helper_directory(
                    state_dir,
                    expected_uid,
                    0o700,
                    true,
                )?;
                self.simulated_mount_active.store(true, Ordering::SeqCst);
                Ok(StateMountInspection {
                    mount_id: 900,
                    unique_mount_id: Some(9000),
                    mount_point: state_dir.to_path_buf(),
                    fs_type: "tmpfs".into(),
                    is_dedicated_mount: true,
                    is_non_propagating: true,
                    is_hardened: true,
                    has_unique_mount_id: true,
                    propagation_tags: vec![],
                    mount_options: vec![
                        "rw".into(),
                        "nosuid".into(),
                        "nodev".into(),
                        "noexec".into(),
                    ],
                })
            })
        }

        fn inspect_state_mount<'a>(
            &'a self,
            state_dir: &'a Path,
            _expected_uid: u32,
        ) -> ControllerFuture<'a, StateMountInspection> {
            Box::pin(async move {
                let active = self.simulated_mount_active.load(Ordering::SeqCst);
                Ok(StateMountInspection {
                    mount_id: 900,
                    unique_mount_id: Some(9000),
                    mount_point: if active {
                        state_dir.to_path_buf()
                    } else {
                        Path::new("/").into()
                    },
                    fs_type: "tmpfs".into(),
                    is_dedicated_mount: active,
                    is_non_propagating: true,
                    is_hardened: active,
                    has_unique_mount_id: true,
                    propagation_tags: vec![],
                    mount_options: if active {
                        vec![
                            "rw".into(),
                            "nosuid".into(),
                            "nodev".into(),
                            "noexec".into(),
                        ]
                    } else {
                        vec!["rw".into()]
                    },
                })
            })
        }

        fn unmount_state_mount<'a>(
            &'a self,
            state_dir: &'a Path,
            expected_uid: u32,
        ) -> ControllerFuture<'a, bool> {
            Box::pin(async move {
                super::super::state_inspection::require_clean_helper_state_dir(
                    state_dir,
                    expected_uid,
                )?;
                Ok(self.simulated_mount_active.swap(false, Ordering::SeqCst))
            })
        }

        fn probe_service_ready<'a>(
            &'a self,
            paths: &'a NetworkHelperInstallPaths,
            unit_name: &'a str,
            expected_service_uid: u32,
            expected_binary_sha256: &'a str,
            prior_pid: Option<u32>,
            probe_peer: Option<(u32, u32)>,
        ) -> ControllerFuture<'a, HelperReadinessProbe> {
            Box::pin(async move {
                poll_service_ready_common(
                    true,
                    ProbeReadyRequest {
                        paths,
                        unit_name,
                        expected_service_uid,
                        expected_binary_sha256,
                        prior_pid,
                        probe_peer,
                        expected_dropin: None,
                    },
                )
                .await
            })
        }

        fn after_switch_hook(&self) -> ControllerFuture<'_, ()> {
            Box::pin(async move {
                if self.crash_after_switch.load(Ordering::SeqCst) {
                    return Err(InstallError::ServiceCommand);
                }
                Ok(())
            })
        }
    }
}
