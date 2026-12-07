#![cfg(unix)]
use roxiproxy_ipc::{
    MAX_FRAME_BYTES, PROTOCOL_VERSION,
    adapters::{probe, read_frame, write_frame},
    dto::{Capability, Method, RemoteErrorCode, Reply, Request, Response},
    errors::IpcError,
    handlers::serve_connection,
};
use std::time::Duration;
use tokio::{
    io::AsyncWriteExt,
    net::{UnixListener, UnixStream},
};

const LIMIT: Duration = Duration::from_secs(2);

fn hello(min: u16, max: u16) -> Request {
    Request {
        id: 1,
        version: 0,
        body: Method::Hello {
            min_version: min,
            max_version: max,
        },
    }
}

async fn exchange(stream: &mut UnixStream, request: &Request) -> Response {
    write_frame(stream, request, LIMIT).await.unwrap();
    read_frame(stream, LIMIT).await.unwrap()
}

#[tokio::test]
async fn real_unix_listener_negotiates_and_pings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve_connection(stream, LIMIT).await.unwrap();
    });
    let peer = probe(&path, LIMIT).await.unwrap();
    assert_eq!(peer.version, PROTOCOL_VERSION);
    assert_eq!(peer.product, "RoxiProxy");
    assert_eq!(peer.core_version, roxiproxy_core::CORE_VERSION);
    assert_eq!(peer.capabilities, vec![Capability::Ping]);
    server.await.unwrap();
}

#[tokio::test]
async fn incompatible_range_is_structured() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection(server, LIMIT));
    assert_eq!(
        exchange(&mut client, &hello(2, 4)).await,
        Response {
            id: 1,
            body: Reply::Error {
                code: RemoteErrorCode::IncompatibleVersion
            }
        }
    );
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn ping_before_handshake_is_rejected() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection(server, LIMIT));
    let reply = exchange(
        &mut client,
        &Request {
            id: 1,
            version: 1,
            body: Method::Ping,
        },
    )
    .await;
    assert_eq!(
        reply.body,
        Reply::Error {
            code: RemoteErrorCode::HandshakeRequired
        }
    );
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn invalid_version_after_handshake_is_rejected() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection(server, LIMIT));
    assert!(matches!(
        exchange(&mut client, &hello(1, 1)).await.body,
        Reply::Hello { .. }
    ));
    let reply = exchange(
        &mut client,
        &Request {
            id: 2,
            version: 2,
            body: Method::Ping,
        },
    )
    .await;
    assert_eq!(
        reply.body,
        Reply::Error {
            code: RemoteErrorCode::IncompatibleVersion
        }
    );
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn duplicate_request_id_is_rejected() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection(server, LIMIT));
    exchange(&mut client, &hello(1, 1)).await;
    let reply = exchange(
        &mut client,
        &Request {
            id: 1,
            version: 1,
            body: Method::Ping,
        },
    )
    .await;
    assert_eq!(
        reply.body,
        Reply::Error {
            code: RemoteErrorCode::InvalidRequest
        }
    );
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn invalid_frame_lengths_rejected_before_body() {
    for size in [0, (MAX_FRAME_BYTES + 1) as u32, u32::MAX] {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        writer.write_u32(size).await.unwrap();
        assert!(matches!(
            read_frame::<Request, _>(&mut reader, LIMIT).await,
            Err(IpcError::InvalidFrameSize)
        ));
    }
}

#[tokio::test]
async fn malformed_json_does_not_echo_input() {
    let (mut writer, mut reader) = UnixStream::pair().unwrap();
    let data = b"secret-marker [";
    writer.write_u32(data.len() as u32).await.unwrap();
    writer.write_all(data).await.unwrap();
    let err = read_frame::<Request, _>(&mut reader, LIMIT)
        .await
        .unwrap_err();
    assert!(matches!(err, IpcError::InvalidJson(_)));
    assert!(!err.to_string().contains("secret-marker"));
}

#[tokio::test]
async fn partial_frame_times_out() {
    let (mut writer, mut reader) = UnixStream::pair().unwrap();
    writer.write_u32(32).await.unwrap();
    writer.write_all(b"{").await.unwrap();
    assert!(matches!(
        read_frame::<Request, _>(&mut reader, Duration::from_millis(40)).await,
        Err(IpcError::Timeout)
    ));
}

#[tokio::test]
async fn disconnected_peer_errors() {
    let (writer, mut reader) = UnixStream::pair().unwrap();
    drop(writer);
    assert!(matches!(
        read_frame::<Request, _>(&mut reader, LIMIT).await,
        Err(IpcError::Io(_))
    ));
}

#[tokio::test]
async fn client_rejects_mismatched_response_id() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _: Request = read_frame(&mut stream, LIMIT).await.unwrap();
        write_frame(
            &mut stream,
            &Response {
                id: 99,
                body: Reply::Pong,
            },
            LIMIT,
        )
        .await
        .unwrap();
    });
    assert!(matches!(
        probe(&path, LIMIT).await,
        Err(IpcError::UnexpectedResponse)
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn client_rejects_wrong_product() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request: Request = read_frame(&mut stream, LIMIT).await.unwrap();
        write_frame(
            &mut stream,
            &Response {
                id: request.id,
                body: Reply::Hello {
                    version: 1,
                    product: "other".into(),
                    core_version: "1".into(),
                    capabilities: vec![Capability::Ping],
                },
            },
            LIMIT,
        )
        .await
        .unwrap();
    });
    assert!(matches!(
        probe(&path, LIMIT).await,
        Err(IpcError::UnexpectedResponse)
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn client_deadline_covers_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(LIMIT).await;
    });
    assert!(matches!(
        probe(&path, Duration::from_millis(40)).await,
        Err(IpcError::Timeout)
    ));
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn missing_socket_does_not_report_success() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        probe(&dir.path().join("missing.sock"), LIMIT).await,
        Err(IpcError::Io(_))
    ));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn service_probe_binds_peer_to_expected_pid() {
    use roxiproxy_ipc::adapters::probe_service;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = serve_connection(stream, LIMIT).await;
        }
    });
    assert!(
        probe_service(&path, LIMIT, std::process::id())
            .await
            .is_ok()
    );
    assert!(matches!(
        probe_service(&path, LIMIT, 0).await,
        Err(IpcError::UnauthorizedPeer)
    ));
    task.await.unwrap();
}
