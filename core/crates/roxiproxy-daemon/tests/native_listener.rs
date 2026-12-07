#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use roxiproxy_core::providers::{
    adapters::native::NativeConnector,
    contracts::TunnelConnector,
    models::{
        Credential, Destination, EngineId, Profile, ProfileId, ProfileSpec, Protocol, Security,
        Transport,
    },
};
use roxiproxy_daemon::engines::{actions::Supervisor, errors::SupervisorError, models::InstanceId};
use std::{
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, sleep, timeout},
};
const WAIT: Duration = Duration::from_secs(5);

fn profile(addr: SocketAddr, protocol: Protocol) -> Profile {
    Profile {
        id: ProfileId::parse("00000000000000000000000000000001").unwrap(),
        revision: 1,
        has_credential: true,
        spec: ProfileSpec {
            label: "local fixture".into(),
            engine: EngineId::Native,
            protocol,
            host: addr.ip().to_string(),
            port: addr.port(),
            transport: Transport::Tcp,
            security: Security::None,
        },
    }
}
async fn wait_until(mut condition: impl FnMut() -> bool) {
    let until = Instant::now() + WAIT;
    while !condition() {
        assert!(Instant::now() < until, "condition timeout");
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn scoped_native_listener_reuses_authenticated_route_and_revokes_on_stop() {
    let root = tempfile::tempdir().unwrap();
    let runtime = root.path().join("runtime");
    std::fs::create_dir(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut supervisor = Supervisor::new(
        env!("CARGO_BIN_EXE_roxiproxy-daemon").into(),
        runtime.join("roxiproxy"),
        root.path().join("providers"),
    )
    .unwrap();

    // All endpoints are private, ephemeral, and local to this test. The
    // upstream fixture accepts only the echo destination and the exact
    // synthetic upstream credential; it never dials a requested address.
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut clients = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _=clients.join_next(),if !clients.is_empty()=>{},
                connection=echo.accept()=>{
                    let(mut stream,_)=connection.unwrap();
                    clients.spawn(async move{
                        let mut data=[0u8;32];
                        loop {
                            let n=stream.read(&mut data).await.unwrap_or(0);
                            if n==0 || stream.write_all(&data[..n]).await.is_err(){break}
                        }
                    });
                }
            }
        }
    });
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let observed = accepted.clone();
    let reject = Arc::new(AtomicBool::new(false));
    let reject_upstream = reject.clone();
    let upstream_task = tokio::spawn(async move {
        let mut clients = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _=clients.join_next(),if !clients.is_empty()=>{},
                connection=upstream.accept()=>{
                    let(mut stream,_)=connection.unwrap();
                    let observed=observed.clone();
                    let reject=reject_upstream.clone();
                    clients.spawn(async move{
                        let mut header=Vec::new();
                        while !header.ends_with(b"\r\n\r\n"){
                            assert!(header.len()<8192);
                            header.push(stream.read_u8().await.unwrap());
                        }
                        let header=String::from_utf8(header).unwrap();
                        assert!(header.starts_with(&format!("CONNECT {echo_addr} HTTP/1.1\r\n")));
                        assert!(header.contains("Proxy-Authorization: Basic cWE6Zml4dHVyZQ==\r\n"));
                        if reject.load(Ordering::SeqCst){
                        stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").await.unwrap();
                        return;
                    }
                    observed.fetch_add(1,Ordering::SeqCst);
                        let mut target=TcpStream::connect(echo_addr).await.unwrap();
                        stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                        let _=tokio::io::copy_bidirectional(&mut stream,&mut target).await;
                    });
                }
            }
        }
    });
    let credential =
        Credential::new(br#"{"username":"qa","password":"fixture"}"#.to_vec()).unwrap();
    let session = supervisor
        .prepare_native(
            InstanceId::parse("00000000000000000000000000000002").unwrap(),
            profile(upstream_addr, Protocol::Http),
            Some(credential),
            true,
        )
        .unwrap();
    let destination = Destination::new(&echo_addr.ip().to_string(), echo_addr.port()).unwrap();
    assert!(matches!(
        session.start_listener(destination.clone(), false).await,
        Err(SupervisorError::ConsentRequired)
    ));
    let access = session
        .start_listener(destination.clone(), true)
        .await
        .unwrap();
    assert!(access.endpoint.ip().is_loopback());
    assert_eq!(access.identity, *session.identity());
    assert!(session.snapshot().listener_observed);
    assert!(!session.snapshot().route_authorized);
    assert!(matches!(
        session.start_listener(destination.clone(), true).await,
        Err(SupervisorError::Duplicate)
    ));

    let local = profile(access.endpoint, Protocol::Socks5);
    let connector = NativeConnector::new();
    let mut no_auth = TcpStream::connect(access.endpoint).await.unwrap();
    no_auth.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    timeout(WAIT, no_auth.read_exact(&mut method))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(method, [5, 255]);
    drop(no_auth);
    let wrong = Credential::new(br#"{"username":"roxiproxy","password":"wrong-fixture"}"#.to_vec())
        .unwrap();
    assert!(
        connector
            .open_tunnel(&local, Some(&wrong), &destination, WAIT)
            .await
            .is_err()
    );
    let other = Destination::new("127.0.0.1", if echo_addr.port() == 1 { 2 } else { 1 }).unwrap();
    assert!(
        connector
            .open_tunnel(&local, Some(&access.credential), &other, WAIT)
            .await
            .is_err()
    );
    wait_until(|| session.snapshot().active_relays == 0).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    // Four unfinished local handshakes consume the per-session budget;
    // a fifth is closed without opening an upstream connection.
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(TcpStream::connect(access.endpoint).await.unwrap());
    }
    wait_until(|| session.snapshot().active_relays == 4).await;
    let mut rejected = TcpStream::connect(access.endpoint).await.unwrap();
    let mut byte = [0];
    let ended = timeout(WAIT, rejected.read(&mut byte)).await.unwrap();
    assert!(ended.is_err() || matches!(ended, Ok(0)));
    drop(held);
    drop(rejected);
    wait_until(|| session.snapshot().active_relays == 0).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 0);

    // Reuse the same authenticated listener twice; both actual local
    // byte relays traverse the configured authenticated HTTP upstream.
    for _ in 0..2 {
        let mut stream = connector
            .open_tunnel(&local, Some(&access.credential), &destination, WAIT)
            .await
            .unwrap();
        stream.write_all(b"fixture-echo").await.unwrap();
        let mut reply = [0u8; 12];
        timeout(WAIT, stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"fixture-echo");
        drop(stream);
        wait_until(|| session.snapshot().active_relays == 0).await;
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    // The echo target is deliberately NOT a TLS server. Even with a working
    // relay and valid local/upstream credentials, HTTPS route observation
    // must fail rather than treating an open listener as healthy.
    assert!(matches!(
        session.probe_listener(&access, WAIT, false).await,
        Err(SupervisorError::ConsentRequired)
    ));
    assert!(matches!(
        session.probe_listener(&access, WAIT, true).await,
        Err(SupervisorError::NativeProbe(_))
    ));
    wait_until(|| session.snapshot().active_relays == 0).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
    assert!(!session.snapshot().route_authorized);

    // Upstream refusal must not turn into a direct dial of the reachable
    // echo destination, even with valid local authentication.
    reject.store(true, Ordering::SeqCst);
    assert!(
        connector
            .open_tunnel(&local, Some(&access.credential), &destination, WAIT)
            .await
            .is_err()
    );
    wait_until(|| session.snapshot().active_relays == 0).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
    reject.store(false, Ordering::SeqCst);
    // In-flight relay must drain and old credential must not remain usable.
    let mut stream = connector
        .open_tunnel(&local, Some(&access.credential), &destination, WAIT)
        .await
        .unwrap();
    assert_eq!(session.snapshot().active_relays, 1);
    supervisor.stop_native(session.identity()).unwrap();
    assert!(!session.snapshot().listener_observed);
    let mut byte = [0];
    let ended = timeout(WAIT, stream.read(&mut byte)).await.unwrap();
    assert!(ended.is_err() || matches!(ended, Ok(0)));
    drop(stream);
    let until = Instant::now() + WAIT;
    while !supervisor.is_empty() {
        supervisor.tick().await;
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(session.snapshot().active_relays, 0);
    assert!(TcpStream::connect(access.endpoint).await.is_err());
    assert!(matches!(
        session.probe_listener(&access, WAIT, true).await,
        Err(SupervisorError::NativeSessionStopped)
    ));

    assert!(matches!(
        session.start_listener(destination, true).await,
        Err(SupervisorError::NativeSessionStopped)
    ));
    upstream_task.abort();
    echo_task.abort();
    let _ = upstream_task.await;
    let _ = echo_task.await;
    println!(
        "Actual scoped authenticated Native listener: repeated local byte relay, destination and auth rejection, stop/drain PASS"
    );
}
