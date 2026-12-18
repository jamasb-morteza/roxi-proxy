//! Non-root status service fixture for isolated `systemd --user` restart and
//! SIGKILL recovery acceptance in `RP-06B.06B.03E`. Refuses execution as root.
use roxiproxy_network_helper::{
    actions::OwnershipJournal, adapters::ServiceSocket, handlers::serve_connection,
};
use std::{ffi::OsString, path::PathBuf, process::ExitCode, time::Duration};
use tokio::{
    signal::unix::{SignalKind, signal},
    task::JoinSet,
};

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Option<(PathBuf, PathBuf)> {
    if args.next()?.to_str()? != "--socket" {
        return None;
    }
    let socket = PathBuf::from(args.next()?);
    if args.next()?.to_str()? != "--state-dir" {
        return None;
    }
    let state_dir = PathBuf::from(args.next()?);
    if args.next().is_some() || !socket.is_absolute() || !state_dir.is_absolute() {
        return None;
    }
    Some((socket, state_dir))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let uid = rustix::process::geteuid().as_raw();
    if uid == 0 || rustix::process::getegid().as_raw() == 0 {
        eprintln!("fixture_systemd_helper refuses execution as root");
        return ExitCode::FAILURE;
    }
    let Some((socket_path, state_dir)) = parse_args(std::env::args_os().skip(1)) else {
        eprintln!("Usage: fixture_systemd_helper --socket PATH --state-dir PATH");
        return ExitCode::from(2);
    };

    let journal = match OwnershipJournal::open(&state_dir) {
        Ok(journal) => journal,
        Err(error) => {
            eprintln!("fixture_systemd_helper journal open failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    if !journal.is_empty() {
        eprintln!("fixture_systemd_helper refuses startup with unresolved ownership entries");
        return ExitCode::FAILURE;
    }
    let _journal = journal;

    let socket = match ServiceSocket::bind_unprivileged_fixture(&socket_path) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("fixture_systemd_helper socket bind failed: {error}");
            return ExitCode::FAILURE;
        }
    };

    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(sig) => sig,
        Err(_) => return ExitCode::FAILURE,
    };
    let mut interrupt = match signal(SignalKind::interrupt()) {
        Ok(sig) => sig,
        Err(_) => return ExitCode::FAILURE,
    };
    let mut tasks = JoinSet::new();
    let mut code = ExitCode::SUCCESS;
    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = socket.listener.accept(), if tasks.len() < 16 => {
                let Ok((stream, _)) = accepted else {
                    code = ExitCode::FAILURE;
                    break;
                };
                tasks.spawn(serve_connection(stream, uid));
            }
        }
    }

    drop(socket);
    if tokio::time::timeout(Duration::from_secs(2), async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    code
}
