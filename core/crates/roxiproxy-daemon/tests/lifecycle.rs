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
