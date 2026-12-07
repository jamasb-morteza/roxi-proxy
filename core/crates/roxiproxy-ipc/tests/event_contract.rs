#![cfg(unix)]
use roxiproxy_ipc::{
    adapters::{EventClient, probe, read_frame, write_frame},
    dto::{Capability, DaemonPhase, Method, RemoteErrorCode, Reply, Request, Response},
    errors::IpcError,
    handlers::{serve_connection, serve_connection_with_events},
    services::EventBus,
};
use std::time::Duration;
use tokio::{
    io::AsyncWriteExt,
    net::{UnixListener, UnixStream},
};

const WAIT: Duration = Duration::from_secs(3);

async fn handshake(stream: &mut UnixStream, version: u16) -> Response {
    write_frame(
        stream,
        &Request {
            id: 1,
            version: 0,
            body: Method::Hello {
                min_version: version,
                max_version: version,
            },
        },
        WAIT,
    )
    .await
    .unwrap();
    read_frame(stream, WAIT).await.unwrap()
}

async fn subscribe_raw(stream: &mut UnixStream) -> Response {
    write_frame(
        stream,
        &Request {
            id: 2,
            version: 2,
            body: Method::Subscribe,
        },
        WAIT,
    )
    .await
    .unwrap();
    read_frame(stream, WAIT).await.unwrap()
}

#[tokio::test]
async fn legacy_v1_still_only_advertises_ping() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection_with_events(server, WAIT, EventBus::new()));
    assert!(
        matches!(handshake(&mut client, 1).await.body, Reply::Hello { version: 1, capabilities, .. } if capabilities == vec![Capability::Ping])
    );
    write_frame(
        &mut client,
        &Request {
            id: 2,
            version: 1,
            body: Method::Ping,
        },
        WAIT,
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame::<Response, _>(&mut client, WAIT)
            .await
            .unwrap()
            .body,
        Reply::Pong
    );
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn current_probe_negotiates_v2_with_events() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve_connection_with_events(stream, WAIT, EventBus::new())
            .await
            .unwrap();
    });
    let peer = probe(&path, WAIT).await.unwrap();
    assert_eq!(peer.version, 2);
    assert_eq!(
        peer.capabilities,
        vec![Capability::Ping, Capability::Events, Capability::Cancel]
    );
    task.await.unwrap();
}

#[tokio::test]
async fn old_server_rejects_v2_subscription_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve_connection(stream, WAIT).await.unwrap();
    });
    assert!(matches!(
        EventClient::subscribe(&path, WAIT).await,
        Err(IpcError::Remote(RemoteErrorCode::IncompatibleVersion))
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn snapshot_events_cancel_and_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let bus = EventBus::new();
    let server_bus = bus.clone();
    let task = tokio::spawn(async move {
        for n in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let result = serve_connection_with_events(stream, WAIT, server_bus.clone()).await;
            if n == 0 {
                assert!(matches!(result, Err(IpcError::Io(_))));
            } else {
                result.unwrap();
            }
        }
    });
    bus.publish(DaemonPhase::Ready, 4);
    let mut client = EventClient::subscribe(&path, WAIT).await.unwrap();
    assert_eq!(client.snapshot().active_sessions, 4);
    bus.publish(DaemonPhase::Ready, 5);
    assert_eq!(client.next_event(WAIT).await.unwrap().sequence, 2);
    assert!(matches!(
        client.next_event(Duration::from_millis(30)).await,
        Err(IpcError::Timeout)
    ));
    bus.publish(DaemonPhase::Ready, 7);
    client.reconnect().await.unwrap();
    assert_eq!(client.snapshot().active_sessions, 7);
    client.cancel().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn fragmented_cancel_survives_interleaved_event() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let bus = EventBus::new();
    let task = tokio::spawn(serve_connection_with_events(server, WAIT, bus.clone()));
    handshake(&mut client, 2).await;
    assert!(matches!(
        subscribe_raw(&mut client).await.body,
        Reply::Subscribed { .. }
    ));
    let body = serde_json::to_vec(&Request {
        id: 3,
        version: 2,
        body: Method::Cancel { target_id: 2 },
    })
    .unwrap();
    client.write_u32(body.len() as u32).await.unwrap();
    client.write_all(&body[..5]).await.unwrap();
    bus.publish(DaemonPhase::Ready, 1);
    assert!(matches!(
        read_frame::<Response, _>(&mut client, WAIT)
            .await
            .unwrap()
            .body,
        Reply::Event { .. }
    ));
    client.write_all(&body[5..]).await.unwrap();
    assert_eq!(
        read_frame::<Response, _>(&mut client, WAIT).await.unwrap(),
        Response {
            id: 3,
            body: Reply::Cancelled { target_id: 2 }
        }
    );
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn wrong_cancel_target_rejected() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection_with_events(server, WAIT, EventBus::new()));
    handshake(&mut client, 2).await;
    subscribe_raw(&mut client).await;
    write_frame(
        &mut client,
        &Request {
            id: 3,
            version: 2,
            body: Method::Cancel { target_id: 99 },
        },
        WAIT,
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame::<Response, _>(&mut client, WAIT)
            .await
            .unwrap()
            .body,
        Reply::Error {
            code: RemoteErrorCode::InvalidRequest
        }
    );
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn subscriber_limit_and_release_on_cancel() {
    let bus = EventBus::new();
    let mut held = Vec::new();
    for _ in 0..8 {
        let (mut client, server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(serve_connection_with_events(server, WAIT, bus.clone()));
        handshake(&mut client, 2).await;
        assert!(matches!(
            subscribe_raw(&mut client).await.body,
            Reply::Subscribed { .. }
        ));
        held.push((client, task));
    }
    let (mut ninth, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection_with_events(server, WAIT, bus.clone()));
    handshake(&mut ninth, 2).await;
    assert_eq!(
        subscribe_raw(&mut ninth).await.body,
        Reply::Error {
            code: RemoteErrorCode::SubscriptionLimit
        }
    );
    task.await.unwrap().unwrap();
    let (mut client, task) = held.pop().unwrap();
    write_frame(
        &mut client,
        &Request {
            id: 3,
            version: 2,
            body: Method::Cancel { target_id: 2 },
        },
        WAIT,
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame::<Response, _>(&mut client, WAIT)
            .await
            .unwrap()
            .body,
        Reply::Cancelled { target_id: 2 }
    );
    task.await.unwrap().unwrap();
    let (mut replacement, server) = UnixStream::pair().unwrap();
    let replacement_task = tokio::spawn(serve_connection_with_events(server, WAIT, bus.clone()));
    handshake(&mut replacement, 2).await;
    assert!(matches!(
        subscribe_raw(&mut replacement).await.body,
        Reply::Subscribed { .. }
    ));
    drop(replacement);
    assert!(replacement_task.await.unwrap().is_err());
    for (client, task) in held {
        drop(client);
        assert!(task.await.unwrap().is_err());
    }
}

#[tokio::test]
async fn overflow_reports_gap_and_closes_subscription() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let bus = EventBus::new();
    let task = tokio::spawn(serve_connection_with_events(server, WAIT, bus.clone()));
    handshake(&mut client, 2).await;
    assert!(matches!(
        subscribe_raw(&mut client).await.body,
        Reply::Subscribed { .. }
    ));
    // No yield between publications, so the subscriber cannot consume the bounded queue.
    for count in 1..=100 {
        bus.publish(DaemonPhase::Ready, count);
    }
    assert_eq!(
        read_frame::<Response, _>(&mut client, WAIT).await.unwrap(),
        Response {
            id: 2,
            body: Reply::Error {
                code: RemoteErrorCode::EventGap
            }
        }
    );
    task.await.unwrap().unwrap();
    assert!(matches!(
        read_frame::<Response, _>(&mut client, WAIT).await,
        Err(IpcError::Io(_))
    ));
}
