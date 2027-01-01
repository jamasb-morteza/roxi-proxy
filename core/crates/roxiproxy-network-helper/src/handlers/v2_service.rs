//! Opt-in IPC v2 service mode (`--service-v2`) with authenticated in-memory
//! `daemon <-> helper` incarnation registration (`RP-06B.07`).
//!
//! The default capability-free status mode (`privileged_service.rs` / `--service`)
//! remains completely unchanged and fail-closed.
use crate::{
    actions::register_daemon_incarnation_detailed,
    adapters::{
        AnchoredV2Controller, HostV2RoutePlanResolver, MutationDisabledV2Controller, ServiceSocket,
        WholeDeviceTunManager,
    },
    dto::{DaemonIncarnationRegistration, DaemonIncarnationRegistrationReply},
    errors::HelperError,
    handlers::{privileged_service::trusted_executable_at, serve_connection_with_v2},
    models::Owner,
};
use roxiproxy_ipc::{
    adapters::{read_frame, write_frame},
    dto::NetworkHelperRefusalCode,
};
use std::{
    path::Path,
    process::ExitCode,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::UnixStream,
    signal::unix::{SignalKind, signal},
    task::JoinSet,
};

pub struct V2HandoffConfig<'a> {
    pub allowed_uid: u32,
    pub daemon_runtime_dir: &'a Path,
    pub daemon_binary: &'a Path,
    pub state_dir: &'a Path,
    pub fixture: bool,
}

/// Processes one authenticated ephemeral daemon registration request over `UnixStream`.
/// On success, installs the live `AnchoredV2Controller` bound strictly to the
/// connecting daemon's kernel identity and `daemon.lock`.
pub async fn handle_handoff_connection(
    mut stream: UnixStream,
    config: &V2HandoffConfig<'_>,
    resolver: Arc<HostV2RoutePlanResolver>,
    tun_manager: Arc<WholeDeviceTunManager>,
    active_controller: Arc<RwLock<Option<Arc<AnchoredV2Controller>>>>,
) -> Result<(), HelperError> {
    let credentials = stream.peer_cred()?;
    let owner = Owner::authenticate(
        credentials.uid(),
        credentials.pid().and_then(|pid| u32::try_from(pid).ok()),
        config.allowed_uid,
    )
    .ok_or(HelperError::Unauthorized)?;
    let limit = Duration::from_secs(2);
    let registration: DaemonIncarnationRegistration = read_frame(&mut stream, limit)
        .await
        .map_err(HelperError::from)?;
    let registered = match register_daemon_incarnation_detailed(
        owner.uid,
        owner.pid,
        config.allowed_uid,
        config.daemon_runtime_dir,
        config.daemon_binary,
        &registration,
        config.fixture,
    ) {
        Ok(reg) => reg,
        Err((code, detail)) => {
            eprintln!(
                "roxiproxy-network-helper: v2 handoff refused pid={} code={code:?} detail={detail}",
                owner.pid
            );
            write_frame(
                &mut stream,
                &DaemonIncarnationRegistrationReply::refused(code, detail),
                limit,
            )
            .await?;
            return Ok(());
        }
    };
    let controller = if config.fixture {
        AnchoredV2Controller::new_fixture(
            config.state_dir,
            config.allowed_uid,
            registered.verifier,
            resolver,
        )
        .map_err(|_| "fixture anchored v2 controller refused startup state")
    } else {
        AnchoredV2Controller::new_host_detailed(
            config.state_dir,
            config.allowed_uid,
            registered.verifier,
            resolver,
            Some(tun_manager),
        )
    };
    let controller = match controller {
        Ok(ctrl) => Arc::new(ctrl),
        Err(detail) => {
            eprintln!(
                "roxiproxy-network-helper: v2 controller startup refused pid={} detail={detail}",
                owner.pid
            );
            write_frame(
                &mut stream,
                &DaemonIncarnationRegistrationReply::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    detail,
                ),
                limit,
            )
            .await?;
            return Ok(());
        }
    };
    if let Ok(mut guard) = active_controller.write() {
        *guard = Some(controller);
    } else {
        write_frame(
            &mut stream,
            &DaemonIncarnationRegistrationReply::refused(
                NetworkHelperRefusalCode::ForeignObjectConflict,
                "controller slot lock poisoned",
            ),
            limit,
        )
        .await?;
        return Ok(());
    }
    eprintln!(
        "roxiproxy-network-helper: v2 handoff accepted pid={}",
        owner.pid
    );
    write_frame(
        &mut stream,
        &DaemonIncarnationRegistrationReply::Registered {
            incarnation_id_hex: registered.incarnation_id_hex,
        },
        limit,
    )
    .await?;
    Ok(())
}

pub struct V2ServicePaths<'a> {
    pub socket_path: &'a Path,
    pub handoff_socket_path: &'a Path,
    pub state_directory: &'a Path,
    pub daemon_runtime_dir: &'a Path,
    pub daemon_binary: &'a Path,
    pub allowed_uid: u32,
    pub socket_gid: u32,
}

/// Explicitly opted-in root IPC v2 service. Never started by default `--service`.
/// Until a live `roxiproxy-daemon` completes the authenticated ephemeral handoff,
/// all IPC v2 mutating calls remain fail-closed via `MutationDisabledV2Controller`.
pub async fn run(paths: V2ServicePaths<'_>) -> ExitCode {
    if rustix::process::geteuid().as_raw() != 0
        || paths.allowed_uid == 0
        || paths.socket_gid == 0
        || paths.socket_path == paths.handoff_socket_path
        || !std::env::current_exe()
            .ok()
            .is_some_and(|executable| trusted_executable_at(&executable, Path::new("/"), 0))
    {
        eprintln!("roxiproxy-network-helper: v2 service executable or identity is untrusted");
        return ExitCode::FAILURE;
    }

    let socket = match ServiceSocket::bind(paths.socket_path, paths.socket_gid) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("roxiproxy-network-helper: v2 service socket refused: {error}");
            return ExitCode::FAILURE;
        }
    };
    let handoff_socket = match ServiceSocket::bind(paths.handoff_socket_path, paths.socket_gid) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("roxiproxy-network-helper: v2 handoff socket refused: {error}");
            return ExitCode::FAILURE;
        }
    };

    let resolver = Arc::new(HostV2RoutePlanResolver::new());
    let tun_manager = Arc::new(WholeDeviceTunManager::new(
        paths.state_directory.to_path_buf(),
        paths.allowed_uid,
        false,
    ));
    tun_manager.cleanup_stale();
    let active_controller: Arc<RwLock<Option<Arc<AnchoredV2Controller>>>> =
        Arc::new(RwLock::new(None));
    let daemon_runtime_dir = paths.daemon_runtime_dir.to_path_buf();
    let daemon_binary = paths.daemon_binary.to_path_buf();
    let state_directory = paths.state_directory.to_path_buf();

    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(sig) => sig,
        Err(_) => return ExitCode::FAILURE,
    };
    let mut interrupt = match signal(SignalKind::interrupt()) {
        Ok(sig) => sig,
        Err(_) => return ExitCode::FAILURE,
    };
    let mut tasks = JoinSet::new();
    let mut exit_code = ExitCode::SUCCESS;
    eprintln!(
        "roxiproxy-network-helper: opt-in v2 service ready; awaiting authenticated daemon handoff"
    );
    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = handoff_socket.listener.accept(), if tasks.len() < 16 => {
                let Ok((stream, _)) = accepted else {
                    exit_code = ExitCode::FAILURE;
                    break;
                };
                let runtime_dir = daemon_runtime_dir.clone();
                let binary = daemon_binary.clone();
                let state = state_directory.clone();
                let res = resolver.clone();
                let tun = tun_manager.clone();
                let slot = active_controller.clone();
                let uid = paths.allowed_uid;
                tasks.spawn(async move {
                    let cfg = V2HandoffConfig {
                        allowed_uid: uid,
                        daemon_runtime_dir: &runtime_dir,
                        daemon_binary: &binary,
                        state_dir: &state,
                        fixture: false,
                    };
                    let _ = handle_handoff_connection(stream, &cfg, res, tun, slot).await;
                });
            }
            accepted = socket.listener.accept(), if tasks.len() < 16 => {
                let Ok((stream, _)) = accepted else {
                    exit_code = ExitCode::FAILURE;
                    break;
                };
                let slot = active_controller.clone();
                let uid = paths.allowed_uid;
                tasks.spawn(async move {
                    let current = slot.read().ok().and_then(|g| g.clone());
                    if let Some(ctrl) = current {
                        let _ = serve_connection_with_v2(stream, uid, ctrl.as_ref()).await;
                    } else {
                        let fallback = MutationDisabledV2Controller;
                        let _ = serve_connection_with_v2(stream, uid, &fallback).await;
                    }
                });
            }
        }
    }

    let _ = tun_manager.stop();
    drop(handoff_socket);
    drop(socket);
    if tokio::time::timeout(Duration::from_secs(3), async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    exit_code
}
