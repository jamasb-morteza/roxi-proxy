#![cfg(target_os = "linux")]
use roxiproxy_ipc::{
    adapters::{probe, read_frame, write_frame},
    dto::{Method, Request, Response},
    errors::IpcError,
};
use std::{
    fs,
    os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixListener as StdListener,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};
use tokio::net::UnixStream;

const WAIT: Duration = Duration::from_secs(5);

struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    runtime: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let runtime = root.path().join("runtime");
        fs::create_dir(&home).unwrap();
        fs::create_dir(&runtime).unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            _root: root,
            home,
            runtime,
        }
    }

    fn app_dir(&self) -> PathBuf {
        self.runtime.join("roxiproxy")
    }
    fn socket(&self) -> PathBuf {
        self.app_dir().join("core.sock")
    }
    fn prepare_app_dir(&self) {
        fs::create_dir(self.app_dir()).unwrap();
        fs::set_permissions(self.app_dir(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_roxiproxy-daemon"));
        cmd.env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", &self.runtime);
        for name in [
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
        ] {
            cmd.env_remove(name);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }
    fn spawn(&self) -> Process {
        Process(self.command().spawn().unwrap())
    }
    fn long_timeout(&self) {
        let config = self.home.join(".config/roxiproxy");
        fs::create_dir_all(&config).unwrap();
        fs::write(
            config.join("config.toml"),
            "schema_version = 1\nlog_level = 'info'\nipc_timeout_ms = 30000\n",
        )
        .unwrap();
    }
}

struct Process(Child);
impl Process {
    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "daemon failed to exit");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn signal(&self, name: &str) {
        assert!(
            Command::new("kill")
                .args([name, &self.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
    }

    async fn ready(&mut self, socket: &Path) {
        let deadline = Instant::now() + WAIT;
        loop {
            assert!(
                self.0.try_wait().unwrap().is_none(),
                "daemon exited before ready"
            );
            if probe(socket, Duration::from_millis(100)).await.is_ok() {
                return;
            }
            assert!(Instant::now() < deadline, "daemon failed to become ready");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn real_process_ready_permissions_and_sigterm() {
    let f = Fixture::new();
    let mut daemon = f.spawn();
    daemon.ready(&f.socket()).await;
    assert_eq!(
        fs::metadata(f.app_dir()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(f.socket()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(f.app_dir().join("daemon.lock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
    assert!(!f.socket().exists());
    assert!(f.app_dir().join("daemon.lock").exists());
    assert!(
        probe(&f.socket(), Duration::from_millis(100))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn second_daemon_fails_and_first_survives() {
    let f = Fixture::new();
    let mut first = f.spawn();
    first.ready(&f.socket()).await;
    let mut second = f.spawn();
    assert!(!second.wait().success());
    assert!(probe(&f.socket(), WAIT).await.is_ok());
    first.signal("-INT");
    assert!(first.wait().success());
    assert!(!f.socket().exists());
}

#[tokio::test]
async fn sigkill_leaves_stale_socket_and_restart_recovers() {
    let f = Fixture::new();
    let mut first = f.spawn();
    first.ready(&f.socket()).await;
    first.0.kill().unwrap();
    assert!(!first.wait().success());
    assert!(f.socket().exists());
    let mut second = f.spawn();
    second.ready(&f.socket()).await;
    second.signal("-TERM");
    assert!(second.wait().success());
    assert!(!f.socket().exists());
}

#[test]
fn rejects_missing_or_insecure_runtime_base() {
    let f = Fixture::new();
    fs::set_permissions(&f.runtime, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!f.spawn().wait().success());
    assert!(!f.app_dir().exists());
    let mut process = Process(f.command().env_remove("XDG_RUNTIME_DIR").spawn().unwrap());
    assert!(!process.wait().success());
}

#[test]
fn rejects_symlink_runtime_and_preserves_target() {
    let f = Fixture::new();
    let target = f.home.join("target");
    fs::create_dir(&target).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&target, f.app_dir()).unwrap();
    assert!(!f.spawn().wait().success());
    assert!(fs::symlink_metadata(f.app_dir()).unwrap().is_symlink());
    assert_eq!(fs::read_dir(target).unwrap().count(), 0);
}

#[test]
fn rejects_insecure_app_directory_without_chmod() {
    let f = Fixture::new();
    f.prepare_app_dir();
    fs::set_permissions(f.app_dir(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!f.spawn().wait().success());
    assert_eq!(
        fs::metadata(f.app_dir()).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

#[test]
fn rejects_lock_symlink_without_touching_target() {
    let f = Fixture::new();
    f.prepare_app_dir();
    let target = f.home.join("target");
    fs::write(&target, "keep").unwrap();
    symlink(&target, f.app_dir().join("daemon.lock")).unwrap();
    assert!(!f.spawn().wait().success());
    assert_eq!(fs::read_to_string(target).unwrap(), "keep");
}

#[test]
fn rejects_non_socket_without_removing_it() {
    let f = Fixture::new();
    f.prepare_app_dir();
    fs::write(f.socket(), "keep").unwrap();
    assert!(!f.spawn().wait().success());
    assert_eq!(fs::read_to_string(f.socket()).unwrap(), "keep");
}

#[test]
fn rejects_live_socket_without_removing_it() {
    let f = Fixture::new();
    f.prepare_app_dir();
    let listener = StdListener::bind(f.socket()).unwrap();
    assert!(!f.spawn().wait().success());
    assert!(f.socket().exists());
    drop(listener);
}

#[test]
fn invalid_config_fails_before_creating_runtime() {
    let f = Fixture::new();
    let config = f.home.join(".config/roxiproxy");
    fs::create_dir_all(&config).unwrap();
    fs::write(config.join("config.toml"), "invalid [").unwrap();
    assert!(!f.spawn().wait().success());
    assert!(!f.app_dir().exists());
}

async fn hold_session(socket: &Path) -> UnixStream {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    let request = Request {
        id: 1,
        version: 0,
        body: Method::Hello {
            min_version: 1,
            max_version: 1,
        },
    };
    write_frame(&mut stream, &request, WAIT).await.unwrap();
    let _: Response = read_frame(&mut stream, WAIT).await.unwrap();
    stream
}

#[tokio::test]
async fn bounded_sessions_and_shutdown_of_idle_clients() {
    let f = Fixture::new();
    f.long_timeout();
    let mut daemon = f.spawn();
    daemon.ready(&f.socket()).await;
    let mut held = Vec::new();
    for _ in 0..32 {
        held.push(hold_session(&f.socket()).await);
    }
    assert!(matches!(
        probe(&f.socket(), Duration::from_millis(100)).await,
        Err(IpcError::Timeout)
    ));
    drop(held.pop());
    assert!(probe(&f.socket(), WAIT).await.is_ok());
    daemon.signal("-TERM");
    let started = Instant::now();
    assert!(daemon.wait().success());
    assert!(started.elapsed() < WAIT);
    assert!(!f.socket().exists());
    drop(held);
}

#[tokio::test]
async fn concurrent_clients_all_get_real_replies() {
    let f = Fixture::new();
    let mut daemon = f.spawn();
    daemon.ready(&f.socket()).await;
    let mut jobs = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let socket = f.socket();
        jobs.spawn(async move { probe(&socket, WAIT).await.unwrap() });
    }
    let mut count = 0;
    while let Some(result) = jobs.join_next().await {
        assert_eq!(result.unwrap().product, "RoxiProxy");
        count += 1;
    }
    assert_eq!(count, 16);
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
}

#[tokio::test]
async fn live_daemon_events_and_graceful_stopping() {
    use roxiproxy_ipc::{adapters::EventClient, dto::DaemonPhase};
    let f = Fixture::new();
    let mut daemon = f.spawn();
    daemon.ready(&f.socket()).await;
    let mut subscriber = EventClient::subscribe(&f.socket(), WAIT).await.unwrap();
    let snapshot = subscriber.snapshot().clone();
    assert_eq!(snapshot.phase, DaemonPhase::Ready);
    assert!(snapshot.active_sessions >= 1);
    assert_eq!(probe(&f.socket(), WAIT).await.unwrap().version, 2);
    let event = subscriber.next_event(WAIT).await.unwrap();
    assert_eq!(event.sequence, snapshot.sequence + 1);
    daemon.signal("-TERM");
    loop {
        if subscriber.next_event(WAIT).await.unwrap().phase == DaemonPhase::Stopping {
            break;
        }
    }
    assert!(daemon.wait().success());
    assert!(!f.socket().exists());
}

#[tokio::test]
async fn subscription_reconnects_to_new_daemon_after_crash() {
    use roxiproxy_ipc::adapters::EventClient;
    let f = Fixture::new();
    let mut first = f.spawn();
    first.ready(&f.socket()).await;
    let mut subscriber = EventClient::subscribe(&f.socket(), WAIT).await.unwrap();
    first.0.kill().unwrap();
    assert!(!first.wait().success());
    // Buffered changes can arrive before EOF; do not treat them as post-restart events.
    loop {
        if subscriber.next_event(WAIT).await.is_err() {
            break;
        }
    }
    let mut second = f.spawn();
    second.ready(&f.socket()).await;
    subscriber.reconnect().await.unwrap();
    assert!(subscriber.snapshot().active_sessions >= 1);
    subscriber.cancel().await.unwrap();
    second.signal("-TERM");
    assert!(second.wait().success());
}

#[tokio::test]
async fn real_daemon_supports_v3_empty_inventory_and_rejects_unknown_stop() {
    use roxiproxy_ipc::{
        adapters::{list_instances, stop_instance},
        dto::RemoteErrorCode,
    };
    let f = Fixture::new();
    let mut daemon = f.spawn();
    let until = Instant::now() + WAIT;
    loop {
        if probe(&f.socket(), Duration::from_millis(200)).await.is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        list_instances(&f.socket(), Duration::from_secs(1))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        stop_instance(
            &f.socket(),
            Duration::from_secs(1),
            "00000000000000000000000000000001"
        )
        .await,
        Err(IpcError::Remote(RemoteErrorCode::InstanceNotFound))
    ));
    assert!(probe(&f.socket(), Duration::from_secs(1)).await.is_ok());
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
}

#[tokio::test]
async fn real_daemon_profile_inventory_is_read_only_paginated_and_versioned() {
    use roxiproxy_core::providers::{
        contracts::ProfileRepository,
        models::{Credential, EngineId, ProfileSpec, Protocol, Security, Transport},
        repositories::SqliteProfiles,
    };
    use roxiproxy_ipc::{
        adapters::{list_instances, list_profiles},
        dto::RemoteErrorCode,
    };
    let f = Fixture::new();
    let mut daemon = f.spawn();
    daemon.ready(&f.socket()).await;
    let data = f.home.join(".local/share/roxiproxy");
    assert!(matches!(
        list_profiles(&f.socket(), WAIT, 25, None).await,
        Err(IpcError::Remote(RemoteErrorCode::ProfileStoreUnavailable))
    ));
    assert!(!data.exists());
    let mut repo = SqliteProfiles::open(&data).unwrap();
    let secret = Credential::new(b"private-fixture-not-for-inventory".to_vec()).unwrap();
    let spec = ProfileSpec {
        label: "fixture".into(),
        engine: EngineId::Native,
        protocol: Protocol::Socks5,
        host: "private.example.test".into(),
        port: 1234,
        transport: Transport::Tcp,
        security: Security::None,
    };
    for _ in 0..3 {
        repo.create(&spec, Some(&secret)).unwrap();
    }
    drop(repo);
    let db = data.join("profiles/profiles.sqlite3");
    let bytes = fs::read(&db).unwrap();
    let a = list_profiles(&f.socket(), WAIT, 2, None).await.unwrap();
    assert_eq!(a.profiles.len(), 2);
    assert_eq!(a.next_after.as_deref(), Some(a.profiles[1].id.as_str()));
    let b = list_profiles(&f.socket(), WAIT, 2, a.next_after.as_deref())
        .await
        .unwrap();
    assert_eq!(b.profiles.len(), 1);
    assert!(b.next_after.is_none());
    assert!(a.profiles[1].id < b.profiles[0].id);
    let raw = serde_json::to_string(&a).unwrap();
    assert!(!raw.contains("private-fixture") && !raw.contains("private.example.test"));
    assert!(
        a.profiles
            .iter()
            .all(|p| p.has_credential && p.revision == 1)
    );
    assert_eq!(fs::read(&db).unwrap(), bytes);
    assert!(list_instances(&f.socket(), WAIT).await.unwrap().is_empty());
    assert_eq!(probe(&f.socket(), WAIT).await.unwrap().version, 2);
    let mut stream = UnixStream::connect(f.socket()).await.unwrap();
    write_frame(
        &mut stream,
        &Request {
            id: 1,
            version: 0,
            body: Method::Hello {
                min_version: 3,
                max_version: 3,
            },
        },
        WAIT,
    )
    .await
    .unwrap();
    let reply: Response = read_frame(&mut stream, WAIT).await.unwrap();
    assert!(matches!(
        reply.body,
        roxiproxy_ipc::dto::Reply::Hello { version: 3, .. }
    ));
    write_frame(
        &mut stream,
        &Request {
            id: 2,
            version: 3,
            body: Method::ListProfiles {
                limit: 2,
                after: None,
            },
        },
        WAIT,
    )
    .await
    .unwrap();
    let reply: Response = read_frame(&mut stream, WAIT).await.unwrap();
    assert_eq!(
        reply.body,
        roxiproxy_ipc::dto::Reply::Error {
            code: RemoteErrorCode::InvalidRequest
        }
    );
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
}

#[tokio::test]
async fn real_daemon_v5_empty_inventory_and_exact_stop_validation() {
    use roxiproxy_ipc::{
        adapters::list_connections,
        dto::{ConnectionIdentity, RemoteErrorCode, Reply},
    };
    let f = Fixture::new();
    let mut daemon = f.spawn();
    daemon.ready(&f.socket()).await;
    assert!(
        list_connections(&f.socket(), WAIT)
            .await
            .unwrap()
            .is_empty()
    );
    let identity = ConnectionIdentity {
        instance_id: "00000000000000000000000000000001".into(),
        incarnation: "00000000000000000000000000000002".into(),
        profile_id: "00000000000000000000000000000003".into(),
        revision: 1,
    };
    for (version, consent, expected) in [
        (5, false, RemoteErrorCode::ConsentRequired),
        (5, true, RemoteErrorCode::InstanceNotFound),
        (4, true, RemoteErrorCode::InvalidRequest),
    ] {
        let mut stream = UnixStream::connect(f.socket()).await.unwrap();
        write_frame(
            &mut stream,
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
        let reply: Response = read_frame(&mut stream, WAIT).await.unwrap();
        assert!(matches!(reply.body,Reply::Hello{version:v,..} if v==version));
        write_frame(
            &mut stream,
            &Request {
                id: 2,
                version,
                body: Method::StopConnection {
                    identity: identity.clone(),
                    consent,
                },
            },
            WAIT,
        )
        .await
        .unwrap();
        let reply: Response = read_frame(&mut stream, WAIT).await.unwrap();
        assert_eq!(reply.body, Reply::Error { code: expected });
    }
    assert!(probe(&f.socket(), WAIT).await.is_ok());
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
}

#[tokio::test]
async fn real_daemon_native_diagnostics_start_probe_stop_and_reuse() {
    use roxiproxy_core::providers::{
        contracts::ProfileRepository,
        models::{Credential, EngineId, ProfileSpec, Protocol, Security, Transport},
        repositories::SqliteProfiles,
    };
    use roxiproxy_ipc::{
        adapters::{
            list_connections, list_native_diagnostics, probe_native_diagnostic,
            start_native_diagnostic, stop_native_diagnostic,
        },
        dto::{DiagnosticHealth, DiagnosticTarget, RemoteErrorCode, Reply, StartNativeDiagnostic},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{sleep, timeout},
    };
    let f = Fixture::new();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = upstream.local_addr().unwrap();
    // A real private upstream fixture, deliberately refuses the authenticated
    // CONNECT after verifying exact destination and credentials.
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = target.local_addr().unwrap();
    let data = f.home.join(".local/share/roxiproxy");
    let mut repo = SqliteProfiles::open(&data).unwrap();
    let secret = Credential::new(br#"{"username":"qa","password":"fixture"}"#.to_vec()).unwrap();
    let spec = ProfileSpec {
        label: "local QA".into(),
        engine: EngineId::Native,
        protocol: Protocol::Http,
        host: "127.0.0.1".into(),
        port: addr.port(),
        transport: Transport::Tcp,
        security: Security::None,
    };
    let saved = repo.create(&spec, Some(&secret)).unwrap();
    drop(repo);
    let db = data.join("profiles/profiles.sqlite3");
    let bytes = fs::read(&db).unwrap();
    let mut daemon = f.spawn();
    daemon.ready(&f.socket()).await;
    assert!(
        list_native_diagnostics(&f.socket(), WAIT)
            .await
            .unwrap()
            .is_empty()
    );
    let request = StartNativeDiagnostic {
        instance_id: "00000000000000000000000000000001".into(),
        profile_id: saved.id.as_str().into(),
        revision: 1,
        target: DiagnosticTarget {
            host: "127.0.0.1".into(),
            port: dest.port(),
        },
    };
    // Wire-level consent refusal (client checks alone are not sufficient).
    for (version, consent, expected) in [
        (6, false, RemoteErrorCode::ConsentRequired),
        (5, true, RemoteErrorCode::InvalidRequest),
    ] {
        let mut stream = UnixStream::connect(f.socket()).await.unwrap();
        write_frame(
            &mut stream,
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
        let reply: Response = read_frame(&mut stream, WAIT).await.unwrap();
        assert!(matches!(reply.body,Reply::Hello{version:v,..} if v==version));
        write_frame(
            &mut stream,
            &Request {
                id: 2,
                version,
                body: Method::StartNativeDiagnostic {
                    request: request.clone(),
                    consent,
                },
            },
            WAIT,
        )
        .await
        .unwrap();
        let reply: Response = read_frame(&mut stream, WAIT).await.unwrap();
        assert_eq!(reply.body, Reply::Error { code: expected });
    }
    let mut stale = request.clone();
    stale.revision = 2;
    assert!(matches!(
        start_native_diagnostic(&f.socket(), WAIT, &stale, true).await,
        Err(IpcError::Remote(
            RemoteErrorCode::DiagnosticProfileUnavailable
        ))
    ));
    let first = start_native_diagnostic(&f.socket(), WAIT, &request, true)
        .await
        .unwrap();
    assert!(first.listener_observed && !first.route_authorized);
    assert_eq!(first.health, DiagnosticHealth::Unchecked);
    assert_eq!(first.target, Some(request.target.clone()));
    assert!(
        timeout(Duration::from_millis(100), upstream.accept())
            .await
            .is_err(),
        "Start must not probe automatically"
    );
    assert!(matches!(
        start_native_diagnostic(&f.socket(), WAIT, &request, true).await,
        Err(IpcError::Remote(RemoteErrorCode::DiagnosticDuplicate))
    ));
    let raw = serde_json::to_string(&first).unwrap();
    assert!(
        !raw.contains("credential")
            && !raw.contains("password")
            && !raw.contains("endpoint")
            && !raw.contains("fixture")
    );
    assert!(
        list_connections(&f.socket(), WAIT)
            .await
            .unwrap()
            .is_empty()
    );

    assert!(matches!(
        probe_native_diagnostic(&f.socket(), WAIT, &first.identity, false).await,
        Err(IpcError::Remote(RemoteErrorCode::ConsentRequired))
    ));
    probe_native_diagnostic(&f.socket(), WAIT, &first.identity, true)
        .await
        .unwrap();
    let (mut stream, _) = timeout(WAIT, upstream.accept()).await.unwrap().unwrap();
    let mut header = Vec::new();
    timeout(WAIT, async {
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 8192);
            header.push(stream.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    let header = String::from_utf8(header).unwrap();
    assert!(header.starts_with(&format!("CONNECT {dest} HTTP/1.1\r\n")));
    assert!(header.contains("Proxy-Authorization: Basic cWE6Zml4dHVyZQ==\r\n"));
    let checking = list_native_diagnostics(&f.socket(), WAIT).await.unwrap();
    assert_eq!(checking[0].health, DiagnosticHealth::Checking);
    assert!(!checking[0].route_authorized);
    assert!(matches!(
        probe_native_diagnostic(&f.socket(), WAIT, &first.identity, true).await,
        Err(IpcError::Remote(RemoteErrorCode::DiagnosticBusy))
    ));
    stream
        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        .await
        .unwrap();
    drop(stream);
    let until = Instant::now() + WAIT;
    loop {
        let rows = list_native_diagnostics(&f.socket(), WAIT).await.unwrap();
        if rows[0].health == DiagnosticHealth::Failed {
            assert_eq!(rows[0].error_code.as_deref(), Some("PROXY_REJECTED"));
            assert!(rows[0].age_ms.is_some());
            assert!(!rows[0].route_authorized);
            break;
        }
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    assert!(
        timeout(Duration::from_millis(100), target.accept())
            .await
            .is_err(),
        "No direct fallback"
    );
    stop_native_diagnostic(&f.socket(), WAIT, &first.identity, true)
        .await
        .unwrap();
    let until = Instant::now() + WAIT;
    while !list_native_diagnostics(&f.socket(), WAIT)
        .await
        .unwrap()
        .is_empty()
    {
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    let second = start_native_diagnostic(&f.socket(), WAIT, &request, true)
        .await
        .unwrap();
    assert_ne!(second.identity.incarnation, first.identity.incarnation);
    assert!(matches!(
        stop_native_diagnostic(&f.socket(), WAIT, &first.identity, true).await,
        Err(IpcError::Remote(
            RemoteErrorCode::ConnectionIdentityMismatch
        ))
    ));
    assert!(matches!(
        probe_native_diagnostic(&f.socket(), WAIT, &first.identity, true).await,
        Err(IpcError::Remote(
            RemoteErrorCode::ConnectionIdentityMismatch
        ))
    ));
    // Stop during an actual in-flight upstream handshake. The task must
    // release its resources, not later overwrite the revoked observation.
    probe_native_diagnostic(&f.socket(), WAIT, &second.identity, true)
        .await
        .unwrap();
    let (mut stalled, _) = timeout(WAIT, upstream.accept()).await.unwrap().unwrap();
    let mut request_bytes = Vec::new();
    timeout(WAIT, async {
        while !request_bytes.ends_with(b"\r\n\r\n") {
            assert!(request_bytes.len() < 8192);
            request_bytes.push(stalled.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    let rows = list_native_diagnostics(&f.socket(), WAIT).await.unwrap();
    assert_eq!(rows[0].health, DiagnosticHealth::Checking);
    stop_native_diagnostic(&f.socket(), WAIT, &second.identity, true)
        .await
        .unwrap();
    let mut byte = [0];
    let ended = timeout(WAIT, stalled.read(&mut byte)).await.unwrap();
    assert!(ended.is_err() || matches!(ended, Ok(0)));
    let until = Instant::now() + WAIT;
    while !list_native_diagnostics(&f.socket(), WAIT)
        .await
        .unwrap()
        .is_empty()
    {
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(fs::read(db).unwrap(), bytes);
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
}

#[tokio::test]
async fn stale_native_diagnostic_revision_is_revoked_before_probe_admission() {
    use roxiproxy_core::providers::{
        contracts::{CredentialChange, ProfileRepository},
        models::{EngineId, ProfileSpec, Protocol, Security, Transport},
        repositories::SqliteProfiles,
    };
    use roxiproxy_ipc::{
        adapters::{list_native_diagnostics, probe_native_diagnostic, start_native_diagnostic},
        dto::{DiagnosticHealth, DiagnosticTarget, RemoteErrorCode, StartNativeDiagnostic},
    };
    use tokio::time::{sleep, timeout};
    let f = Fixture::new();
    let data = f.home.join(".local/share/roxiproxy");
    let mut repo = SqliteProfiles::open(&data).unwrap();
    // Inert local endpoint: this test must reject admission before contacting it.
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut spec = ProfileSpec {
        label: "revision fixture".into(),
        engine: EngineId::Native,
        protocol: Protocol::Socks5,
        host: "127.0.0.1".into(),
        port: upstream.local_addr().unwrap().port(),
        transport: Transport::Tcp,
        security: Security::None,
    };
    let saved = repo.create(&spec, None).unwrap();
    let mut daemon = f.spawn();
    daemon.ready(&f.socket()).await;
    let mut request = StartNativeDiagnostic {
        instance_id: "00000000000000000000000000000001".into(),
        profile_id: saved.id.as_str().into(),
        revision: 1,
        target: DiagnosticTarget {
            host: "fixture.test".into(),
            port: 443,
        },
    };
    let first = start_native_diagnostic(&f.socket(), WAIT, &request, true)
        .await
        .unwrap();
    assert_eq!(first.health, DiagnosticHealth::Unchecked);
    spec.label = "changed fixture".into();
    let updated = repo
        .update(&saved.id, 1, &spec, CredentialChange::Keep)
        .unwrap();
    assert_eq!(updated.revision, 2);
    assert!(matches!(
        probe_native_diagnostic(&f.socket(), WAIT, &first.identity, true).await,
        Err(IpcError::Remote(
            RemoteErrorCode::DiagnosticProfileUnavailable
        ))
    ));
    let until = Instant::now() + WAIT;
    while !list_native_diagnostics(&f.socket(), WAIT)
        .await
        .unwrap()
        .is_empty()
    {
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    request.revision = 2;
    let second = start_native_diagnostic(&f.socket(), WAIT, &request, true)
        .await
        .unwrap();
    assert_ne!(second.identity.incarnation, first.identity.incarnation);
    assert!(matches!(
        probe_native_diagnostic(&f.socket(), WAIT, &first.identity, true).await,
        Err(IpcError::Remote(
            RemoteErrorCode::ConnectionIdentityMismatch
        ))
    ));
    assert_eq!(
        list_native_diagnostics(&f.socket(), WAIT).await.unwrap()[0].identity,
        second.identity
    );
    repo.delete(&saved.id, 2).unwrap();
    assert!(matches!(
        probe_native_diagnostic(&f.socket(), WAIT, &second.identity, true).await,
        Err(IpcError::Remote(
            RemoteErrorCode::DiagnosticProfileUnavailable
        ))
    ));
    let until = Instant::now() + WAIT;
    while !list_native_diagnostics(&f.socket(), WAIT)
        .await
        .unwrap()
        .is_empty()
    {
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    assert!(
        timeout(Duration::from_millis(100), upstream.accept())
            .await
            .is_err()
    );
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
}

#[tokio::test]
async fn opted_in_daemon_history_and_bounded_concurrent_manual_probes() {
    use roxiproxy_core::providers::{
        contracts::ProfileRepository,
        models::{
            Destination, EngineId, ProfileSpec, Protocol, Security, SessionProbeScope, Transport,
        },
        repositories::SqliteProfiles,
    };
    use roxiproxy_ipc::{
        adapters::{
            list_native_diagnostics, probe_native_diagnostic, start_native_diagnostic,
            stop_native_diagnostic,
        },
        dto::{DiagnosticHealth, DiagnosticTarget, RemoteErrorCode, StartNativeDiagnostic},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{sleep, timeout},
    };
    let f = Fixture::new();
    let data = f.home.join(".local/share/roxiproxy");
    let mut repo = SqliteProfiles::open(&data).unwrap();
    repo.initialize_groups().unwrap();
    repo.initialize_subscriptions().unwrap();
    repo.initialize_subscription_history().unwrap();
    repo.initialize_refresh_policy().unwrap();
    repo.initialize_detached_references().unwrap();
    repo.initialize_probe_history().unwrap();
    repo.initialize_session_probe_history().unwrap();
    assert_eq!(repo.initialize_probe_history().unwrap(), 8);
    let mut listeners = Vec::new();
    let mut profiles = Vec::new();
    for n in 0..5 {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        profiles.push(
            repo.create(
                &ProfileSpec {
                    label: format!("QA {n}"),
                    engine: EngineId::Native,
                    protocol: Protocol::Http,
                    host: "127.0.0.1".into(),
                    port: upstream.local_addr().unwrap().port(),
                    transport: Transport::Tcp,
                    security: Security::None,
                },
                None,
            )
            .unwrap(),
        );
        listeners.push(upstream);
    }
    drop(repo);
    let mut daemon = f.spawn();
    daemon.ready(&f.socket()).await;
    let target = DiagnosticTarget {
        host: "fixture.invalid".into(),
        port: 443,
    };
    let mut sessions = Vec::new();
    for (n, p) in profiles.iter().enumerate() {
        let req = StartNativeDiagnostic {
            instance_id: format!("{:032x}", n + 1),
            profile_id: p.id.as_str().into(),
            revision: p.revision,
            target: target.clone(),
        };
        sessions.push(
            start_native_diagnostic(&f.socket(), WAIT, &req, true)
                .await
                .unwrap(),
        );
    }
    let scope = |n: usize| {
        SessionProbeScope::new(
            profiles[n].id.clone(),
            1,
            &sessions[n].identity.instance_id,
            &sessions[n].identity.incarnation,
            Destination::new(&target.host, target.port).unwrap(),
        )
        .unwrap()
    };
    let history = |n: usize| {
        SqliteProfiles::open_existing(&data)
            .unwrap()
            .session_probe_history(&scope(n), 10, None)
            .unwrap()
    };
    let mut stalled = Vec::new();
    for n in 0..4 {
        probe_native_diagnostic(&f.socket(), WAIT, &sessions[n].identity, true)
            .await
            .unwrap();
        let (mut stream, _) = timeout(WAIT, listeners[n].accept()).await.unwrap().unwrap();
        let mut header = Vec::new();
        timeout(WAIT, async {
            while !header.ends_with(b"\r\n\r\n") {
                assert!(header.len() < 8192);
                header.push(stream.read_u8().await.unwrap());
            }
        })
        .await
        .unwrap();
        assert!(header.starts_with(b"CONNECT fixture.invalid:443 HTTP/1.1\r\n"));
        stalled.push(stream);
    }
    assert!(matches!(
        probe_native_diagnostic(&f.socket(), WAIT, &sessions[4].identity, true).await,
        Err(IpcError::Remote(RemoteErrorCode::DiagnosticBusy))
    ));
    assert!(
        timeout(Duration::from_millis(100), listeners[4].accept())
            .await
            .is_err()
    );
    assert!(history(4).attempts.is_empty());
    // Cancel one admitted session. No completed observation is invented.
    stop_native_diagnostic(&f.socket(), WAIT, &sessions[0].identity, true)
        .await
        .unwrap();
    let until = Instant::now() + WAIT;
    while list_native_diagnostics(&f.socket(), WAIT)
        .await
        .unwrap()
        .iter()
        .any(|r| r.identity == sessions[0].identity)
    {
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    assert!(history(0).attempts.is_empty());
    // Completing a real observed failure records it in the daemon scope.
    stalled[1]
        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        .await
        .unwrap();
    let until = Instant::now() + WAIT;
    loop {
        let h = history(1);
        if let Some(row) = h.attempts.first() {
            assert_eq!(h.attempts.len(), 1);
            assert_eq!(row.listener_generation.len(), 32);
            assert_eq!(row.observation.protocol, "http");
            assert_eq!(
                row.observation.error_code.as_deref(),
                Some("PROXY_REJECTED")
            );
            assert_eq!(row.observation.status, None);
            assert_eq!(row.observation.latency_ms, None);
            assert_eq!(h.metrics.failures, 1);
            assert!(!h.route_authorized);
            let one_shot = SqliteProfiles::open_existing(&data)
                .unwrap()
                .probe_history(&profiles[1].id, 1, &scope(1).destination, 10, None)
                .unwrap();
            assert!(one_shot.attempts.is_empty());
            let mut other = scope(1);
            other.incarnation =
                roxiproxy_core::providers::models::ProfileId::parse(&"f".repeat(32)).unwrap();
            assert!(
                SqliteProfiles::open_existing(&data)
                    .unwrap()
                    .session_probe_history(&other, 10, None)
                    .unwrap()
                    .attempts
                    .is_empty()
            );
            break;
        }
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    // A released admission allows another explicitly requested profile.
    let until = Instant::now() + WAIT;
    loop {
        match probe_native_diagnostic(&f.socket(), WAIT, &sessions[4].identity, true).await {
            Ok(()) => break,
            Err(IpcError::Remote(RemoteErrorCode::DiagnosticBusy)) => {
                assert!(Instant::now() < until);
                sleep(Duration::from_millis(10)).await;
            }
            other => panic!("unexpected admission: {other:?}"),
        }
    }
    let (mut stream, _) = timeout(WAIT, listeners[4].accept()).await.unwrap().unwrap();
    let mut header = Vec::new();
    timeout(WAIT, async {
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 8192);
            header.push(stream.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    stream
        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        .await
        .unwrap();
    let until = Instant::now() + WAIT;
    loop {
        let h = history(4);
        if !h.attempts.is_empty() {
            assert_eq!(h.metrics.failures, 1);
            let rows = list_native_diagnostics(&f.socket(), WAIT).await.unwrap();
            if rows
                .iter()
                .any(|r| r.identity == sessions[4].identity && r.health == DiagnosticHealth::Failed)
            {
                break;
            }
        }
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    for session in &sessions[1..] {
        stop_native_diagnostic(&f.socket(), WAIT, &session.identity, true)
            .await
            .unwrap();
    }
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
}

#[tokio::test]
async fn opted_in_monitor_group_and_sampled_events_are_exact_and_bounded() {
    use roxiproxy_core::providers::{
        contracts::{GroupRepository, ProfileRepository},
        models::{EngineId, ProfileSpec, Protocol, Security, Transport},
        repositories::SqliteProfiles,
    };
    use roxiproxy_ipc::{
        adapters::{
            monitor_status, probe_group, set_monitor, start_native_diagnostic,
            stop_native_diagnostic,
        },
        dto::{DiagnosticHealth, DiagnosticTarget, RemoteErrorCode, Reply, StartNativeDiagnostic},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{sleep, timeout},
    };
    let f = Fixture::new();
    let data = f.home.join(".local/share/roxiproxy");
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut repo = SqliteProfiles::open(&data).unwrap();
    repo.initialize_groups().unwrap();
    let spec = ProfileSpec {
        label: "QA".into(),
        engine: EngineId::Native,
        protocol: Protocol::Http,
        host: "127.0.0.1".into(),
        port: upstream.local_addr().unwrap().port(),
        transport: Transport::Tcp,
        security: Security::None,
    };
    let p = repo.create(&spec, None).unwrap();
    let absent = repo.create(&spec, None).unwrap();
    let group = repo.create_group("QA").unwrap();
    let group = repo
        .replace_members(&group.id, 1, &[p.id.clone(), absent.id.clone()])
        .unwrap();
    drop(repo);
    let mut daemon = f.spawn();
    daemon.ready(&f.socket()).await;
    let request = StartNativeDiagnostic {
        instance_id: "1".repeat(32),
        profile_id: p.id.as_str().into(),
        revision: 1,
        target: DiagnosticTarget {
            host: "fixture.invalid".into(),
            port: 443,
        },
    };
    let first = start_native_diagnostic(&f.socket(), WAIT, &request, true)
        .await
        .unwrap();
    let initial = monitor_status(&f.socket(), WAIT).await.unwrap();
    assert!(initial.policies.is_empty());
    assert!(initial.events.iter().any(|e|e.identity==first.identity&&e.current==Some(DiagnosticHealth::Unchecked)));
    assert!(
        timeout(Duration::from_millis(300), upstream.accept())
            .await
            .is_err()
    );
    // Consent must be enforced by server, not just the client.
    for (version, consent, expected) in [
        (7, false, RemoteErrorCode::ConsentRequired),
        (6, true, RemoteErrorCode::InvalidRequest),
    ] {
        let mut stream = UnixStream::connect(f.socket()).await.unwrap();
        write_frame(
            &mut stream,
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
        let reply: Response = read_frame(&mut stream, WAIT).await.unwrap();
        assert!(matches!(reply.body,Reply::Hello{version:v,..} if v==version));
        write_frame(
            &mut stream,
            &Request {
                id: 2,
                version,
                body: Method::SetMonitor {
                    identity: first.identity.clone(),
                    interval_seconds: Some(30),
                    consent,
                },
            },
            WAIT,
        )
        .await
        .unwrap();
        let reply: Response = read_frame(&mut stream, WAIT).await.unwrap();
        assert_eq!(reply.body, Reply::Error { code: expected });
    }
    assert!(
        set_monitor(&f.socket(), WAIT, &first.identity, Some(29), true)
            .await
            .is_err()
    );
    set_monitor(&f.socket(), WAIT, &first.identity, Some(30), true)
        .await
        .unwrap();
    let (mut stream, _) = timeout(WAIT, upstream.accept()).await.unwrap().unwrap();
    let mut header = Vec::new();
    timeout(WAIT, async {
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 8192);
            header.push(stream.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    assert!(header.starts_with(b"CONNECT fixture.invalid:443 HTTP/1.1\r\n"));
    let checking = monitor_status(&f.socket(), WAIT).await.unwrap();
    assert_eq!(checking.policies.len(), 1);
    assert_eq!(checking.policies[0].identity, first.identity);
    assert!(
        checking
            .events
            .iter()
            .any(|e| e.current == Some(DiagnosticHealth::Checking))
    );
    set_monitor(&f.socket(), WAIT, &first.identity, None, true)
        .await
        .unwrap();
    stream
        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        .await
        .unwrap();
    drop(stream);
    let until = Instant::now() + WAIT;
    loop {
        let status = monitor_status(&f.socket(), WAIT).await.unwrap();
        assert!(status.policies.is_empty());
        if status.sessions[0].health == DiagnosticHealth::Failed {
            assert!(
                status
                    .events
                    .iter()
                    .any(|e| e.current == Some(DiagnosticHealth::Failed))
            );
            assert_eq!(status.epoch, initial.epoch);
            break;
        }
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    assert!(
        probe_group(&f.socket(), WAIT, group.id.as_str(), 1, true)
            .await
            .is_err()
    );
    assert!(
        probe_group(&f.socket(), WAIT, group.id.as_str(), group.revision, false)
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(150), upstream.accept())
            .await
            .is_err()
    );
    let report = probe_group(&f.socket(), WAIT, group.id.as_str(), group.revision, true)
        .await
        .unwrap();
    assert_eq!(report.rows.len(), 2);
    let a = report
        .rows
        .iter()
        .find(|r| r.profile_id == p.id.as_str())
        .unwrap();
    assert_eq!(a.identity.as_ref(), Some(&first.identity));
    assert_eq!(a.error, None);
    let missing = report
        .rows
        .iter()
        .find(|r| r.profile_id == absent.id.as_str())
        .unwrap();
    assert_eq!(missing.error, Some(RemoteErrorCode::DiagnosticNotReady));
    assert!(missing.identity.is_none());
    let (mut group_stream, _) = timeout(WAIT, upstream.accept()).await.unwrap().unwrap();
    let mut header = Vec::new();
    timeout(WAIT, async {
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 8192);
            header.push(group_stream.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    stop_native_diagnostic(&f.socket(), WAIT, &first.identity, true)
        .await
        .unwrap();
    let until = Instant::now() + WAIT;
    loop {
        let status = monitor_status(&f.socket(), WAIT).await.unwrap();
        if status.sessions.is_empty() {
            assert!(status.policies.is_empty());
            assert!(
                status
                    .events
                    .iter()
                    .any(|e| e.identity == first.identity && e.current.is_none())
            );
            break;
        }
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    let second = start_native_diagnostic(&f.socket(), WAIT, &request, true)
        .await
        .unwrap();
    assert_ne!(second.identity.incarnation, first.identity.incarnation);
    assert!(matches!(
        set_monitor(&f.socket(), WAIT, &first.identity, Some(30), true).await,
        Err(IpcError::Remote(
            RemoteErrorCode::ConnectionIdentityMismatch
        ))
    ));
    assert!(
        monitor_status(&f.socket(), WAIT)
            .await
            .unwrap()
            .policies
            .is_empty()
    );
    stop_native_diagnostic(&f.socket(), WAIT, &second.identity, true)
        .await
        .unwrap();
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
}

#[tokio::test]
async fn serve_daemon_publishes_checksummed_incarnation_and_cleans_up_on_shutdown() {
    use roxiproxy_core::providers::models::{
        INCARNATION_FILENAME, read_verified_incarnation_metadata,
    };
    use std::os::unix::fs::MetadataExt;

    let f = Fixture::new();
    let mut daemon = f.spawn();
    daemon.ready(&f.socket()).await;

    let app_dir = f.app_dir().canonicalize().unwrap();
    let owner_uid = fs::metadata(&app_dir).unwrap().uid();
    let meta = read_verified_incarnation_metadata(&app_dir, owner_uid).unwrap();
    let lock_meta = fs::metadata(app_dir.join("daemon.lock")).unwrap();
    assert_eq!(meta.pid, daemon.0.id());
    assert_eq!(
        (meta.lock_device, meta.lock_inode),
        (lock_meta.dev(), lock_meta.ino())
    );
    assert_eq!(
        meta.executable_path,
        fs::canonicalize(env!("CARGO_BIN_EXE_roxiproxy-daemon")).unwrap()
    );

    daemon.signal("-TERM");
    assert!(daemon.wait().success());
    assert!(!app_dir.join(INCARNATION_FILENAME).exists());
}
