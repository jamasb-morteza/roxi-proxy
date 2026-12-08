use crate::{adapters::PrivateSocket, handlers::serve_connection};
use std::{path::PathBuf, process::ExitCode};
use tokio::task::JoinSet;

/// Explicit fixture-only mode; no system service installation or root mode.
pub fn entrypoint() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--fixture-socket")) {
        eprintln!("Network helper is disabled; only --fixture-socket PATH is available");
        return ExitCode::FAILURE;
    }
    let Some(path) = args.next().map(PathBuf::from) else {
        return ExitCode::FAILURE;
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
    runtime.block_on(async {
        let Ok(socket) = PrivateSocket::bind(&path) else { return ExitCode::FAILURE; };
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
    })
}
