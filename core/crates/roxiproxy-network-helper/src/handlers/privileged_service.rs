use crate::{
    actions::{OwnershipJournal, RouteLifecycle},
    adapters::{ServiceSocket, host_recovery::HostRecoveryBackend},
    handlers::serve_connection,
};
use std::{fs, os::unix::fs::MetadataExt, path::Path, process::ExitCode, time::Duration};
use tokio::{
    signal::unix::{SignalKind, signal},
    task::JoinSet,
};

/// The privileged service must never execute a helper image writable by
/// the desktop user. Verify the executable and every parent up to a trusted
/// root boundary before opening persistent state or publishing a socket.
pub(crate) fn trusted_executable_at(
    executable: &Path,
    trusted_root: &Path,
    owner_uid: u32,
) -> bool {
    if !executable.is_absolute()
        || !trusted_root.is_absolute()
        || !executable.starts_with(trusted_root)
        || fs::canonicalize(executable).ok().as_deref() != Some(executable)
        || fs::canonicalize(trusted_root).ok().as_deref() != Some(trusted_root)
    {
        return false;
    }
    let Some(relative) = executable.strip_prefix(trusted_root).ok() else {
        return false;
    };
    let mut current = trusted_root.to_path_buf();
    let root_metadata = match fs::symlink_metadata(&current) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if !root_metadata.is_dir()
        || root_metadata.uid() != owner_uid
        || root_metadata.mode() & 0o7022 != 0
    {
        return false;
    }
    for component in relative.components() {
        current.push(component);
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(_) => return false,
        };
        if metadata.uid() != owner_uid || metadata.mode() & 0o7022 != 0 {
            return false;
        }
        if current == executable {
            if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o111 == 0 {
                return false;
            }
        } else if !metadata.is_dir() {
            return false;
        }
    }
    true
}

/// Root-owned status service. Normal routing mutations remain disabled.
/// Host recovery may release prior-boot records or attempt deny-only
/// quarantine on a proven private namespace; incomplete recovery stops startup.
pub async fn run(
    socket_path: &Path,
    state_directory: &Path,
    allowed_uid: u32,
    socket_gid: u32,
) -> ExitCode {
    if rustix::process::geteuid().as_raw() != 0
        || allowed_uid == 0
        || socket_gid == 0
        || !std::env::current_exe()
            .ok()
            .is_some_and(|executable| trusted_executable_at(&executable, Path::new("/"), 0))
    {
        eprintln!(
            "roxiproxy-network-helper: privileged service executable or identity is untrusted"
        );
        return ExitCode::FAILURE;
    }

    let backend = match HostRecoveryBackend::new(state_directory, allowed_uid) {
        Ok(backend) => backend,
        Err(error) => {
            eprintln!("roxiproxy-network-helper: host recovery boundary refused: {error}");
            return ExitCode::FAILURE;
        }
    };
    let journal = match OwnershipJournal::open(state_directory) {
        Ok(journal) => journal,
        Err(error) => {
            eprintln!("roxiproxy-network-helper: journal startup refused: {error}");
            return ExitCode::FAILURE;
        }
    };
    let _lifecycle = match RouteLifecycle::open(backend, journal) {
        Ok(lifecycle) => lifecycle,
        Err(error) => {
            eprintln!("roxiproxy-network-helper: recovery startup refused: {error}");
            return ExitCode::FAILURE;
        }
    };
    let socket = match ServiceSocket::bind(socket_path, socket_gid) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("roxiproxy-network-helper: service socket refused: {error}");
            return ExitCode::FAILURE;
        }
    };

    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(signal) => signal,
        Err(_) => return ExitCode::FAILURE,
    };
    let mut interrupt = match signal(SignalKind::interrupt()) {
        Ok(signal) => signal,
        Err(_) => return ExitCode::FAILURE,
    };
    let mut tasks = JoinSet::new();
    let mut exit_code = ExitCode::SUCCESS;
    eprintln!("roxiproxy-network-helper: privileged status service ready; route mutation disabled");
    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = socket.listener.accept(), if tasks.len() < 16 => {
                let Ok((stream, _)) = accepted else {
                    eprintln!("roxiproxy-network-helper: listener failed");
                    exit_code = ExitCode::FAILURE;
                    break;
                };
                tasks.spawn(serve_connection(stream, allowed_uid));
            }
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn trusted_executable_requires_private_rooted_path_and_single_link() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let executable = root.join("helper");
        fs::write(&executable, b"binary").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        assert!(trusted_executable_at(&executable, &root, uid));

        let hardlink = root.join("helper-link");
        fs::hard_link(&executable, &hardlink).unwrap();
        assert!(!trusted_executable_at(&executable, &root, uid));
        fs::remove_file(hardlink).unwrap();

        fs::set_permissions(&executable, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(!trusted_executable_at(&executable, &root, uid));
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

        let alias = root.join("alias");
        symlink(&executable, &alias).unwrap();
        assert!(!trusted_executable_at(&alias, &root, uid));

        fs::set_permissions(&root, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(!trusted_executable_at(&executable, &root, uid));
    }
}
