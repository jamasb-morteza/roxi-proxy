#![cfg(target_os = "linux")]
use roxiproxy_ipc::{
    MAX_FRAME_BYTES,
    adapters::{network_helper_status, read_frame, write_frame},
    dto::{
        NETWORK_HELPER_VERSION, NetworkHelperMethod, NetworkHelperReply, NetworkHelperRequest,
        NetworkHelperResponse,
    },
    errors::IpcError,
};
use roxiproxy_network_helper::{
    adapters::PrivateSocket, errors::HelperError, handlers::serve_connection, models::Owner,
};
use std::{
    os::unix::fs::{PermissionsExt, symlink},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::UnixStream};
const WAIT: Duration = Duration::from_secs(4);

fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}
fn request(id: u64, version: u16, body: NetworkHelperMethod) -> NetworkHelperRequest {
    NetworkHelperRequest { id, version, body }
}
async fn exchange(req: NetworkHelperRequest) -> NetworkHelperReply {
    let (mut client, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection(server, uid()));
    write_frame(&mut client, &req, WAIT).await.unwrap();
    let response: NetworkHelperResponse = read_frame(&mut client, WAIT).await.unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(response.id, req.id);
    assert_eq!(response.version, NETWORK_HELPER_VERSION);
    response.reply
}

#[tokio::test]
async fn versioned_contract_never_grants_network_mutation() {
    assert_eq!(
        exchange(request(1, 1, NetworkHelperMethod::Status {})).await,
        NetworkHelperReply::Status {
            routing_enabled: false,
            mutation_supported: false
        }
    );
    assert_eq!(
        exchange(request(1, 99, NetworkHelperMethod::Status {})).await,
        NetworkHelperReply::VersionMismatch
    );
    assert_eq!(
        exchange(request(0, 1, NetworkHelperMethod::Status {})).await,
        NetworkHelperReply::InvalidRequest
    );
    for consent in [false, true] {
        for method in [
            NetworkHelperMethod::Apply {
                generation: 1,
                consent,
            },
            NetworkHelperMethod::Revoke {
                generation: 1,
                consent,
            },
        ] {
            assert_eq!(
                exchange(request(2, 1, method)).await,
                NetworkHelperReply::MutationDisabled
            );
        }
    }
}
#[tokio::test]
async fn kernel_peer_uid_is_checked_before_reading() {
    let (_client, server) = UnixStream::pair().unwrap();
    assert!(matches!(
        serve_connection(server, uid().wrapping_add(1)).await,
        Err(HelperError::Unauthorized)
    ));
    assert!(Owner::authenticate(0, Some(10), 0).is_none());
    assert!(Owner::authenticate(uid(), None, uid()).is_none());
    assert!(Owner::authenticate(uid(), Some(0), uid()).is_none());
}
#[tokio::test]
async fn oversized_unknown_and_truncated_frames_are_rejected() {
    for data in [
        b"".as_slice(),
        br#"{"version":1,"id":1,"body":{"method":"status","command":"anything"}}"#,
        br#"{"version":1,"id":1,"body":{"method":"execute"}}"#,
    ] {
        let (mut client, server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(serve_connection(server, uid()));
        client.write_u32(data.len() as u32).await.unwrap();
        client.write_all(data).await.unwrap();
        assert!(matches!(task.await.unwrap(), Err(HelperError::Frame(_))));
    }
    let (mut client, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection(server, uid()));
    client
        .write_u32((MAX_FRAME_BYTES + 1) as u32)
        .await
        .unwrap();
    assert!(matches!(
        task.await.unwrap(),
        Err(HelperError::Frame(IpcError::InvalidFrameSize))
    ));
    let (mut client, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection(server, uid()));
    client.write_u32(50).await.unwrap();
    client.shutdown().await.unwrap();
    assert!(matches!(task.await.unwrap(), Err(HelperError::Frame(_))));
}
#[tokio::test]
async fn silent_peer_times_out() {
    let (_client, server) = UnixStream::pair().unwrap();
    assert!(matches!(
        tokio::time::timeout(WAIT, serve_connection(server, uid()))
            .await
            .unwrap(),
        Err(HelperError::Frame(IpcError::Timeout))
    ));
}
#[tokio::test]
async fn private_socket_refuses_unsafe_paths_and_preserves_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.join("helper.sock");
    std::fs::write(&path, b"keep").unwrap();
    assert!(PrivateSocket::bind(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"keep");
    std::fs::remove_file(&path).unwrap();
    symlink(root.join("missing"), &path).unwrap();
    assert!(PrivateSocket::bind(&path).is_err());
    assert!(
        std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    std::fs::remove_file(&path).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(PrivateSocket::bind(&path).is_err());
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = PrivateSocket::bind(&path).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(PrivateSocket::bind(&path).is_err());
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"replacement").unwrap();
    drop(socket);
    assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
}
#[tokio::test]
async fn client_checks_real_helper_pid_and_status() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.join("helper.sock");
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_roxiproxy-network-helper"))
        .arg("--fixture-socket")
        .arg(&path)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = child.id().unwrap();
    tokio::time::timeout(WAIT, async {
        while !path.exists() {
            assert!(child.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        network_helper_status(&path, pid.wrapping_add(1), WAIT).await,
        Err(IpcError::UnauthorizedPeer)
    ));
    assert_eq!(
        network_helper_status(&path, pid, WAIT).await.unwrap(),
        NetworkHelperReply::Status {
            routing_enabled: false,
            mutation_supported: false
        }
    );
    assert_eq!(
        roxiproxy_ipc::adapters::network_helper_status_for_peer(&path, uid(), None, WAIT)
            .await
            .unwrap(),
        NetworkHelperReply::Status {
            routing_enabled: false,
            mutation_supported: false
        }
    );
    assert!(matches!(
        roxiproxy_ipc::adapters::network_helper_status_for_peer(
            &path,
            uid().wrapping_add(1),
            None,
            WAIT
        )
        .await,
        Err(IpcError::UnauthorizedPeer)
    ));
    child.kill().await.unwrap();
    // Crash leaves a socket path; restarting must refuse to replace it.
    assert!(path.exists());
    let status = tokio::process::Command::new(env!("CARGO_BIN_EXE_roxiproxy-network-helper"))
        .arg("--fixture-socket")
        .arg(&path)
        .status()
        .await
        .unwrap();
    assert!(!status.success());
}

#[test]
fn privileged_service_mode_refuses_unprivileged_launch_without_writes() {
    if uid() == 0 {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let state = root.join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).unwrap();
    let socket = root.join("network-helper.sock");
    let uid = uid().to_string();
    let gid = rustix::process::getegid().as_raw().to_string();
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_roxiproxy-network-helper"))
        .args([
            "--service",
            "--socket",
            socket.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "--allowed-uid",
            &uid,
            "--socket-gid",
            &gid,
        ])
        .status()
        .unwrap();
    assert!(!status.success());
    assert!(!socket.exists());
    assert!(std::fs::read_dir(&state).unwrap().next().is_none());
}
