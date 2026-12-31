use crate::{adapters::PrivateSocket, handlers::serve_connection};
use std::{ffi::OsString, path::PathBuf, process::ExitCode};
use tokio::task::JoinSet;

pub fn entrypoint() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next() {
        Some(mode) if mode == "--fixture-socket" => {
            let Some(path) = args.next().map(PathBuf::from) else {
                return ExitCode::from(2);
            };
            if args.next().is_some() || rustix::process::geteuid().as_raw() == 0 {
                return ExitCode::FAILURE;
            }
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return ExitCode::FAILURE;
            };
            runtime.block_on(run_fixture(path))
        }
        Some(mode) if mode == "--service" => {
            let Some((socket, state, uid, gid)) = parse_service_args(args) else {
                eprintln!(
                    "Usage: roxiproxy-network-helper --service --socket PATH --state-dir PATH --allowed-uid UID --socket-gid GID"
                );
                return ExitCode::from(2);
            };
            if rustix::process::geteuid().as_raw() != 0 {
                eprintln!("roxiproxy-network-helper: --service requires root");
                return ExitCode::FAILURE;
            }
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return ExitCode::FAILURE;
            };
            runtime.block_on(crate::handlers::run_privileged_service(
                &socket, &state, uid, gid,
            ))
        }
        Some(mode) if mode == "--service-v2" => {
            let Some((socket, handoff, state, daemon_runtime, daemon_bin, uid, gid)) =
                parse_service_v2_args(args)
            else {
                eprintln!(
                    "Usage: roxiproxy-network-helper --service-v2 --socket PATH --handoff-socket PATH --state-dir PATH --daemon-runtime-dir PATH --daemon-binary PATH --allowed-uid UID --socket-gid GID"
                );
                return ExitCode::from(2);
            };
            if rustix::process::geteuid().as_raw() != 0 {
                eprintln!("roxiproxy-network-helper: --service-v2 requires root");
                return ExitCode::FAILURE;
            }
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return ExitCode::FAILURE;
            };
            runtime.block_on(crate::handlers::run_v2_service(
                crate::handlers::V2ServicePaths {
                    socket_path: &socket,
                    handoff_socket_path: &handoff,
                    state_directory: &state,
                    daemon_runtime_dir: &daemon_runtime,
                    daemon_binary: &daemon_bin,
                    allowed_uid: uid,
                    socket_gid: gid,
                },
            ))
        }
        _ => {
            eprintln!(
                "Network helper is disabled; only --fixture-socket, --service and opt-in --service-v2 modes are available"
            );
            ExitCode::FAILURE
        }
    }
}

fn parse_service_args(
    mut args: impl Iterator<Item = OsString>,
) -> Option<(PathBuf, PathBuf, u32, u32)> {
    if args.next()?.to_str()? != "--socket" {
        return None;
    }
    let socket = PathBuf::from(args.next()?);
    if args.next()?.to_str()? != "--state-dir" {
        return None;
    }
    let state = PathBuf::from(args.next()?);
    if args.next()?.to_str()? != "--allowed-uid" {
        return None;
    }
    let uid = args.next()?.to_str()?.parse::<u32>().ok()?;
    if args.next()?.to_str()? != "--socket-gid" {
        return None;
    }
    let gid = args.next()?.to_str()?.parse::<u32>().ok()?;
    if args.next().is_some()
        || !socket.is_absolute()
        || !state.is_absolute()
        || uid == 0
        || gid == 0
    {
        return None;
    }
    Some((socket, state, uid, gid))
}

#[allow(clippy::type_complexity)]
fn parse_service_v2_args(
    mut args: impl Iterator<Item = OsString>,
) -> Option<(PathBuf, PathBuf, PathBuf, PathBuf, PathBuf, u32, u32)> {
    let mut next_path = |flag: &str| -> Option<PathBuf> {
        if args.next()?.to_str()? != flag {
            return None;
        }
        let path = PathBuf::from(args.next()?);
        path.is_absolute().then_some(path)
    };
    let socket = next_path("--socket")?;
    let handoff = next_path("--handoff-socket")?;
    let state = next_path("--state-dir")?;
    let daemon_runtime = next_path("--daemon-runtime-dir")?;
    let daemon_bin = next_path("--daemon-binary")?;
    if args.next()?.to_str()? != "--allowed-uid" {
        return None;
    }
    let uid = args.next()?.to_str()?.parse::<u32>().ok()?;
    if args.next()?.to_str()? != "--socket-gid" {
        return None;
    }
    let gid = args.next()?.to_str()?.parse::<u32>().ok()?;
    if args.next().is_some() || uid == 0 || gid == 0 || socket == handoff {
        return None;
    }
    Some((socket, handoff, state, daemon_runtime, daemon_bin, uid, gid))
}

async fn run_fixture(path: PathBuf) -> ExitCode {
    let Ok(socket) = PrivateSocket::bind(&path) else {
        return ExitCode::FAILURE;
    };
    let uid = rustix::process::geteuid().as_raw();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            result = tokio::signal::ctrl_c() => return if result.is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE },
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            result = socket.listener.accept(), if tasks.len() < 16 => {
                let Ok((stream, _)) = result else { return ExitCode::FAILURE; };
                tasks.spawn(serve_connection(stream, uid));
            }
        }
    }
}
