#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ring::{
    digest,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use roxiproxy_daemon::engines::{
    actions::Supervisor,
    errors::SupervisorError,
    handlers::DaemonInstanceControl,
    models::{InstanceId, InstanceSnapshot, InstanceState, LaunchSpec},
};
use roxiproxy_installer::{engines::actions::install_engine, errors::InstallError};
use roxiproxy_release::{
    dto::{ArtifactEntry, EngineManifest},
    models::{EngineKind, EngineTrust},
};
use std::{
    ffi::OsString,
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::Duration,
};
use tokio::time::{Instant, sleep};

const WAIT: Duration = Duration::from_secs(8);
const WRAPPER: &str = env!("CARGO_BIN_EXE_roxiproxy-daemon");
const FIXTURE: &str = r#"
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if(argc!=3) return 2;
  if(!strcmp(argv[1],"exit")) return 5;
  if(!strcmp(argv[1],"idle")) { for(;;) pause(); }
  int fd=socket(AF_INET,SOCK_STREAM,0);
  if(fd<0) return 3;
  struct sockaddr_in addr={0};
  addr.sin_family=AF_INET;
  addr.sin_port=htons((unsigned short)atoi(argv[2]));
  addr.sin_addr.s_addr=htonl(!strcmp(argv[1],"wildcard")?INADDR_ANY:INADDR_LOOPBACK);
  if(bind(fd,(struct sockaddr*)&addr,sizeof(addr)) || listen(fd,16)) return 4;
  for(;;) { int client=accept(fd,0,0); if(client>=0) close(client); }
}
"#;
struct Fixture {
    _root: tempfile::TempDir,
    providers: PathBuf,
    runtime: PathBuf,
    bundle: PathBuf,
    trust: EngineTrust,
}
impl Fixture {
    fn new(parent: Option<&Path>) -> Self {
        Self::with_binary(parent, None)
    }
    fn with_binary(parent: Option<&Path>, binary: Option<&Path>) -> Self {
        Self::with_engine(parent, binary, EngineKind::SingBox, "1.0.0")
    }
    fn with_engine(
        parent: Option<&Path>,
        binary: Option<&Path>,
        kind: EngineKind,
        version: &str,
    ) -> Self {
        let root = match parent {
            Some(p) => tempfile::tempdir_in(p),
            None => tempfile::tempdir(),
        }
        .unwrap();
        let providers = root.path().join("providers");
        let runtime = root.path().join("runtime");
        fs::create_dir(&runtime).unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = runtime.join("roxiproxy");
        let bundle = root.path().join("bundle");
        fs::create_dir(&bundle).unwrap();
        if let Some(binary) = binary {
            fs::copy(binary, bundle.join(kind.name())).unwrap();
        } else {
            let source = root.path().join("fixture.c");
            fs::write(&source, FIXTURE).unwrap();
            assert!(
                Command::new("/usr/bin/cc")
                    .args(["-O2", "-Wall", "-Werror"])
                    .arg(&source)
                    .arg("-o")
                    .arg(bundle.join(kind.name()))
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let key = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        let trust = EngineTrust {
            engine: kind,
            version: version.parse().unwrap(),
            public_key: key.public_key().as_ref().try_into().unwrap(),
        };
        let raw = fs::read(bundle.join(kind.name())).unwrap();
        let manifest = EngineManifest {
            schema_version: 1,
            product: "RoxiProxy Engine".into(),
            engine: trust.engine,
            version: trust.version.to_string(),
            target: "linux-x86_64".into(),
            key_id: trust.key_id(),
            artifact: ArtifactEntry {
                name: kind.name().into(),
                size: raw.len() as u64,
                sha256: hex::encode(digest::digest(&digest::SHA256, &raw)),
            },
        };
        let bytes = serde_json::to_vec(&manifest).unwrap();
        fs::write(bundle.join("engine.json"), &bytes).unwrap();
        fs::write(
            bundle.join("engine.sig"),
            hex::encode(key.sign(&bytes).as_ref()),
        )
        .unwrap();
        install_engine(&providers, &bundle, &trust, true, |_| {}).unwrap();
        Self {
            _root: root,
            providers,
            runtime,
            bundle,
            trust,
        }
    }
    fn trust(&self) -> EngineTrust {
        EngineTrust {
            engine: self.trust.engine,
            version: self.trust.version.clone(),
            public_key: self.trust.public_key,
        }
    }
    fn supervisor(&self) -> Supervisor {
        Supervisor::new(WRAPPER.into(), self.runtime.clone(), self.providers.clone()).unwrap()
    }
}
fn id(n: u32) -> InstanceId {
    InstanceId::parse(&format!("{n:032x}")).unwrap()
}
struct Spec {
    mode: &'static str,
    retries: u8,
}
impl LaunchSpec for Spec {
    fn args(&self, endpoint: SocketAddr, dir: &Path) -> Result<Vec<OsString>, SupervisorError> {
        assert_eq!(
            fs::metadata(dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        Ok(vec![self.mode.into(), endpoint.port().to_string().into()])
    }
    fn startup_timeout(&self) -> Duration {
        Duration::from_millis(800)
    }
    fn restart_limit(&self) -> u8 {
        self.retries
    }
}
fn start(
    s: &mut Supervisor,
    f: &Fixture,
    n: u32,
    mode: &'static str,
    retries: u8,
) -> InstanceSnapshot {
    s.start(id(n), f.trust(), Box::new(Spec { mode, retries }))
        .unwrap()
}
async fn wait_for(
    s: &mut Supervisor,
    n: u32,
    predicate: impl Fn(&InstanceSnapshot) -> bool,
) -> InstanceSnapshot {
    let until = Instant::now() + WAIT;
    loop {
        s.tick().await;
        if let Some(snapshot) = s.snapshots().into_iter().find(|i| i.id == id(n))
            && predicate(&snapshot)
        {
            return snapshot;
        }
        assert!(
            Instant::now() < until,
            "instance timeout: {:?}",
            s.snapshots()
        );
        sleep(Duration::from_millis(30)).await;
    }
}
async fn wait_removed(s: &mut Supervisor, n: u32) {
    let until = Instant::now() + WAIT;
    loop {
        s.tick().await;
        if s.snapshots().iter().all(|i| i.id != id(n)) {
            return;
        }
        assert!(Instant::now() < until, "stop timeout: {:?}", s.snapshots());
        sleep(Duration::from_millis(30)).await;
    }
}
fn kill(pid: u32) {
    use rustix::process::{Pid, Signal, kill_process};
    kill_process(Pid::from_raw(pid as i32).unwrap(), Signal::KILL).unwrap();
}
#[tokio::test]
async fn concurrent_owned_instances_and_dependency_fence() {
    let f = Fixture::new(None);
    let mut s = f.supervisor();
    let first = start(&mut s, &f, 1, "normal", 0);
    assert_eq!(first.state, InstanceState::Starting);
    assert!(first.endpoint.is_none());
    assert!(matches!(
        s.start(
            id(1),
            f.trust(),
            Box::new(Spec {
                mode: "normal",
                retries: 0
            })
        ),
        Err(SupervisorError::Duplicate)
    ));
    start(&mut s, &f, 2, "normal", 0);
    let a = wait_for(&mut s, 1, |i| i.state == InstanceState::EndpointVerified).await;
    let b = wait_for(&mut s, 2, |i| i.state == InstanceState::EndpointVerified).await;
    assert_ne!(a.pid, b.pid);
    assert_ne!(a.endpoint, b.endpoint);
    assert!(
        tokio::net::TcpStream::connect(a.endpoint.unwrap())
            .await
            .is_ok()
    );
    assert!(
        tokio::net::TcpStream::connect(b.endpoint.unwrap())
            .await
            .is_ok()
    );
    assert!(matches!(
        install_engine(&f.providers, &f.bundle, &f.trust, true, |_| {}),
        Err(InstallError::Busy)
    ));
    s.stop(&id(1)).unwrap();
    assert!(
        s.snapshots()
            .iter()
            .find(|i| i.id == id(1))
            .unwrap()
            .endpoint
            .is_none()
    );
    wait_removed(&mut s, 1).await;
    assert!(
        tokio::net::TcpStream::connect(a.endpoint.unwrap())
            .await
            .is_err()
    );
    assert!(
        tokio::net::TcpStream::connect(b.endpoint.unwrap())
            .await
            .is_ok()
    );
    assert!(matches!(
        install_engine(&f.providers, &f.bundle, &f.trust, true, |_| {}),
        Err(InstallError::Busy)
    ));
    s.stop(&id(2)).unwrap();
    wait_removed(&mut s, 2).await;
    assert!(s.is_empty());
    assert_eq!(
        install_engine(&f.providers, &f.bundle, &f.trust, true, |_| {})
            .unwrap()
            .state,
        "already_installed"
    );
    assert_eq!(fs::read_dir(&f.runtime).unwrap().count(), 0);
}
#[tokio::test]
async fn crash_withdraws_endpoint_restarts_once_then_stops() {
    let f = Fixture::new(None);
    let mut s = f.supervisor();
    start(&mut s, &f, 1, "normal", 1);
    let a = wait_for(&mut s, 1, |i| i.state == InstanceState::EndpointVerified).await;
    kill(a.pid.unwrap());
    let waiting = wait_for(&mut s, 1, |i| i.state == InstanceState::RestartWaiting).await;
    assert!(waiting.endpoint.is_none() && waiting.pid.is_none());
    assert!(matches!(
        install_engine(&f.providers, &f.bundle, &f.trust, true, |_| {}),
        Err(InstallError::Busy)
    ));
    let b = wait_for(&mut s, 1, |i| {
        i.state == InstanceState::EndpointVerified && i.restarts == 1
    })
    .await;
    assert_ne!(a.pid, b.pid);
    assert_eq!(a.incarnation, b.incarnation);
    kill(b.pid.unwrap());
    let terminal = wait_for(&mut s, 1, |i| i.state == InstanceState::Failed).await;
    assert_eq!(terminal.restarts, 1);
    assert!(terminal.pid.is_none() && terminal.endpoint.is_none());
    assert_eq!(
        install_engine(&f.providers, &f.bundle, &f.trust, true, |_| {})
            .unwrap()
            .state,
        "already_installed"
    );
    sleep(Duration::from_millis(600)).await;
    s.tick().await;
    assert_eq!(s.snapshots()[0].state, InstanceState::Failed);
    s.stop(&id(1)).unwrap();
    assert!(s.is_empty());
}
#[tokio::test]
async fn early_exit_missing_listener_and_wildcard_never_ready() {
    let f = Fixture::new(None);
    let mut s = f.supervisor();
    for (n, mode) in [(1, "exit"), (2, "idle"), (3, "wildcard")] {
        start(&mut s, &f, n, mode, 0);
    }
    let until = Instant::now() + WAIT;
    loop {
        s.tick().await;
        assert!(s.snapshots().iter().all(|i| i.endpoint.is_none()));
        if s.snapshots()
            .iter()
            .all(|i| i.state == InstanceState::Failed)
        {
            break;
        }
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(30)).await;
    }
    s.begin_shutdown();
    assert!(s.is_empty());
}
#[tokio::test]
async fn shutdown_cancels_pending_restart_and_reaps_owned_children() {
    let f = Fixture::new(None);
    let mut s = f.supervisor();
    start(&mut s, &f, 1, "normal", 3);
    start(&mut s, &f, 2, "normal", 3);
    let a = wait_for(&mut s, 1, |i| i.state == InstanceState::EndpointVerified).await;
    let b = wait_for(&mut s, 2, |i| i.state == InstanceState::EndpointVerified).await;
    kill(a.pid.unwrap());
    wait_for(&mut s, 1, |i| i.state == InstanceState::RestartWaiting).await;
    s.begin_shutdown();
    wait_removed(&mut s, 2).await;
    assert!(s.is_empty());
    assert!(
        tokio::net::TcpStream::connect(b.endpoint.unwrap())
            .await
            .is_err()
    );
    assert!(matches!(
        s.start(
            id(3),
            f.trust(),
            Box::new(Spec {
                mode: "normal",
                retries: 0
            })
        ),
        Err(SupervisorError::Invalid)
    ));
}
#[tokio::test]
async fn authenticated_ipc_list_and_stop_reach_real_supervisor() {
    use roxiproxy_ipc::{
        adapters::{list_instances, probe, stop_instance},
        dto::{InstancePhase, RemoteErrorCode},
        errors::IpcError,
        handlers::serve_connection_with_instances,
        services::EventBus,
    };
    let f = Fixture::new(None);
    let mut s = f.supervisor();
    start(&mut s, &f, 1, "normal", 0);
    start(&mut s, &f, 2, "normal", 0);
    let a = wait_for(&mut s, 1, |i| i.state == InstanceState::EndpointVerified).await;
    let b = wait_for(&mut s, 2, |i| i.state == InstanceState::EndpointVerified).await;
    let control = Arc::new(DaemonInstanceControl::new(s));
    let path = f.runtime.join("test.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let server_control = control.clone();
    let server = tokio::spawn(async move {
        let bus = EventBus::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            serve_connection_with_instances(
                stream,
                Duration::from_secs(2),
                bus.clone(),
                server_control.clone(),
            )
            .await
            .unwrap();
        }
    });
    let deadline = Duration::from_secs(2);
    assert_eq!(probe(&path, deadline).await.unwrap().version, 2);
    let list = list_instances(&path, deadline).await.unwrap();
    assert_eq!(list.len(), 2);
    assert!(
        list.iter()
            .all(|i| i.phase == InstancePhase::EndpointVerified)
    );
    assert!(matches!(
        stop_instance(&path, deadline, id(3).as_str()).await,
        Err(IpcError::Remote(RemoteErrorCode::InstanceNotFound))
    ));
    stop_instance(&path, deadline, id(1).as_str())
        .await
        .unwrap();
    let list = list_instances(&path, deadline).await.unwrap();
    assert!(list.iter().any(|i| i.id == id(1).as_str()
        && i.phase == InstancePhase::Stopping
        && i.endpoint.is_none()));
    {
        let mut supervisor = control.supervisor.lock().await;
        wait_removed(&mut supervisor, 1).await;
    }
    let list = list_instances(&path, deadline).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, id(2).as_str());
    assert!(
        tokio::net::TcpStream::connect(a.endpoint.unwrap())
            .await
            .is_err()
    );
    assert!(
        tokio::net::TcpStream::connect(b.endpoint.unwrap())
            .await
            .is_ok()
    );
    server.abort();
    let _ = server.await;
    let mut supervisor = control.supervisor.lock().await;
    supervisor.begin_shutdown();
    wait_removed(&mut supervisor, 2).await;
}
#[test]
#[ignore = "subprocess entry used only by parent_death_kills_foreground_child"]
fn crash_parent_entry() {
    let parent = std::env::var_os("ROXI_TEST_CRASH_ROOT").expect("fixture root");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let f = Fixture::new(Some(Path::new(&parent)));
        let mut s = f.supervisor();
        start(&mut s, &f, 1, "normal", 0);
        let a = wait_for(&mut s, 1, |i| i.state == InstanceState::EndpointVerified).await;
        let marker = Path::new(&parent).join("marker");
        let tmp = Path::new(&parent).join("marker.tmp");
        fs::write(&tmp, format!("{} {}", a.pid.unwrap(), a.endpoint.unwrap())).unwrap();
        fs::rename(tmp, marker).unwrap();
        std::future::pending::<()>().await;
    });
}
#[test]
fn parent_death_kills_foreground_child() {
    let root = tempfile::tempdir().unwrap();
    let mut parent = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_parent_entry", "--ignored", "--nocapture"])
        .env("ROXI_TEST_CRASH_ROOT", root.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let until = std::time::Instant::now() + WAIT;
    let marker = root.path().join("marker");
    let line = loop {
        if let Ok(line) = fs::read_to_string(&marker) {
            break line;
        }
        if std::time::Instant::now() >= until || parent.try_wait().unwrap().is_some() {
            let _ = parent.kill();
            let _ = parent.wait();
            panic!("crash fixture did not become ready")
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let (pid, address) = line.split_once(' ').unwrap();
    let address: SocketAddr = address.parse().unwrap();
    assert!(std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_ok());
    parent.kill().unwrap();
    parent.wait().unwrap();
    let until = std::time::Instant::now() + WAIT;
    loop {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"));
        let dead = stat.is_err()
            || stat.as_ref().is_ok_and(|s| {
                s.rsplit_once(") ")
                    .is_some_and(|(_, tail)| tail.starts_with("Z ") || tail.starts_with("X "))
            });
        if dead
            && std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err()
        {
            break;
        }
        assert!(
            std::time::Instant::now() < until,
            "foreground child survived parent death"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let engine = fs::read_dir(root.path())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path().join("providers/sing-box"))
        .find(|p| p.is_dir())
        .unwrap();
    assert!(matches!(
        roxiproxy_installer::engines::models::require_no_runtime_fences(&engine),
        Err(InstallError::RecoveryRequired)
    ));
}

/// Only run in an isolated network namespace. No external target or upstream
/// is configured; all inbound requests are explicitly rejected.
#[tokio::test]
#[ignore = "opt-in, requires local sing-box and isolated network namespace"]
async fn actual_sing_box_local_listeners() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    struct SingBox;
    impl LaunchSpec for SingBox {
        fn args(&self, endpoint: SocketAddr, dir: &Path) -> Result<Vec<OsString>, SupervisorError> {
            use std::{io::Write, os::unix::fs::OpenOptionsExt};
            let config = dir.join("config.json");
            let body = serde_json::json!({
                "log":{"disabled":true},
                "inbounds":[{"type":"socks","tag":"local-test","listen":"127.0.0.1","listen_port":endpoint.port()}],
                "outbounds":[{"type":"direct","tag":"unused"}],
                "route":{"rules":[{"inbound":["local-test"],"action":"reject"}]}
            });
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&config)
                .map_err(|_| SupervisorError::Runtime)?;
            file.write_all(&serde_json::to_vec(&body).unwrap())
                .map_err(|_| SupervisorError::Runtime)?;
            Ok(vec!["run".into(), "-c".into(), config.into_os_string()])
        }
        fn startup_timeout(&self) -> Duration {
            Duration::from_secs(8)
        }
    }
    // Require a fresh network namespace with no non-loopback interfaces.
    let interfaces = fs::read_to_string("/proc/net/dev").unwrap();
    let names = interfaces
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        ["lo"],
        "refusing to run outside isolated network namespace"
    );
    let f = Fixture::with_binary(None, Some(Path::new("/usr/bin/sing-box")));
    let probe =
        roxiproxy_installer::engines::actions::probe_engine_version(&f.providers, &f.trust, true)
            .await
            .unwrap();
    assert!(!probe.runtime_ready);
    assert_eq!(
        probe.matches_release,
        probe.reported_version == probe.version
    );
    println!(
        "Actual signed sing-box version command: {}, manifest {}, matches: {}",
        probe.reported_version, probe.version, probe.matches_release
    );
    let mut s = f.supervisor();
    for n in [1, 2] {
        s.start(id(n), f.trust(), Box::new(SingBox)).unwrap();
    }
    let a = wait_for(&mut s, 1, |i| i.state == InstanceState::EndpointVerified).await;
    let b = wait_for(&mut s, 2, |i| i.state == InstanceState::EndpointVerified).await;
    assert_ne!(a.endpoint, b.endpoint);
    assert_ne!(a.pid, b.pid);
    async fn handshake(endpoint: SocketAddr) {
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut conn = tokio::net::TcpStream::connect(endpoint).await.unwrap();
            conn.write_all(&[5, 1, 0]).await.unwrap();
            let mut response = [0; 2];
            conn.read_exact(&mut response).await.unwrap();
            assert_eq!(response, [5, 0]);
        })
        .await
        .unwrap();
    }
    handshake(a.endpoint.unwrap()).await;
    handshake(b.endpoint.unwrap()).await;
    println!(
        "Actual sing-box signed host snapshot: pid {:?}, endpoint {:?}; pid {:?}, endpoint {:?}; SOCKS5 negotiation PASS",
        a.pid, a.endpoint, b.pid, b.endpoint
    );
    s.stop(&id(1)).unwrap();
    wait_removed(&mut s, 1).await;
    assert!(
        tokio::net::TcpStream::connect(a.endpoint.unwrap())
            .await
            .is_err()
    );
    handshake(b.endpoint.unwrap()).await;
    s.begin_shutdown();
    wait_removed(&mut s, 2).await;
    assert!(s.is_empty());
    assert_eq!(fs::read_dir(&f.runtime).unwrap().count(), 0);
}

#[tokio::test]
async fn capacity_and_invalid_policy_fail_before_extra_child_spawn() {
    let f = Fixture::new(None);
    let mut s = f.supervisor();
    assert!(matches!(
        s.start(
            id(99),
            f.trust(),
            Box::new(Spec {
                mode: "normal",
                retries: 4
            })
        ),
        Err(SupervisorError::Invalid)
    ));
    assert!(s.is_empty());
    for n in 1..=16 {
        start(&mut s, &f, n, "idle", 0);
    }
    assert_eq!(s.snapshots().len(), 16);
    assert!(matches!(
        s.start(
            id(17),
            f.trust(),
            Box::new(Spec {
                mode: "normal",
                retries: 0
            })
        ),
        Err(SupervisorError::Capacity)
    ));
    s.begin_shutdown();
    let until = Instant::now() + WAIT;
    while !s.is_empty() {
        s.tick().await;
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(fs::read_dir(&f.runtime).unwrap().count(), 0);
}

#[tokio::test]
async fn version_three_is_opt_in_and_old_handler_rejects_it() {
    use roxiproxy_ipc::{
        adapters::{list_instances, read_frame, write_frame},
        dto::{Method, RemoteErrorCode, Reply, Request, Response},
        errors::IpcError,
        handlers::serve_connection_with_events,
        services::EventBus,
    };
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("old.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            serve_connection_with_events(stream, Duration::from_secs(2), EventBus::new())
                .await
                .unwrap();
        }
    });
    let d = Duration::from_secs(2);
    assert!(matches!(
        list_instances(&path, d).await,
        Err(IpcError::Remote(RemoteErrorCode::IncompatibleVersion))
    ));
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    write_frame(
        &mut stream,
        &Request {
            id: 1,
            version: 0,
            body: Method::Hello {
                min_version: 2,
                max_version: 2,
            },
        },
        d,
    )
    .await
    .unwrap();
    let hello: Response = read_frame(&mut stream, d).await.unwrap();
    assert!(matches!(hello.body, Reply::Hello { version: 2, .. }));
    write_frame(
        &mut stream,
        &Request {
            id: 2,
            version: 2,
            body: Method::ListInstances,
        },
        d,
    )
    .await
    .unwrap();
    let reply: Response = read_frame(&mut stream, d).await.unwrap();
    assert_eq!(
        reply.body,
        Reply::Error {
            code: RemoteErrorCode::InvalidRequest
        }
    );
    task.await.unwrap();
}

#[tokio::test]
async fn selected_external_refuses_missing_selection_and_unverified_version_output() {
    use roxiproxy_core::providers::models::{
        Credential, EngineId, Profile, ProfileId, ProfileSpec, Protocol, Security, Transport,
    };
    use roxiproxy_daemon::engines::models::ExternalLaunch;
    use roxiproxy_installer::engines::actions::{VersionOperation, manage_version};
    let f = Fixture::new(None);
    let mut supervisor = f.supervisor();
    let spec = || {
        ExternalLaunch::new(
        Profile{id:ProfileId::parse(id(1).as_str()).unwrap(),revision:1,has_credential:true,
            spec:ProfileSpec{label:"fixture".into(),engine:EngineId::SingBox,protocol:Protocol::Vmess,
                host:"127.0.0.1".into(),port:8443,transport:Transport::Tcp,security:Security::None}},
        Credential::new(br#"{"schema_version":1,"auth":{"kind":"vmess","uuid":"f7af8e27-47c3-4f89-847b-9ecfaeb2a462"},"transport":{"kind":"tcp"},"security":{"kind":"none"}}"#.to_vec()).unwrap(),0).unwrap()
    };
    assert!(matches!(
        supervisor
            .start_selected_external(id(1), spec(), f.trust())
            .await,
        Err(SupervisorError::Lease)
    ));
    assert!(supervisor.is_empty());
    manage_version(&f.providers, &f.trust, VersionOperation::Select, true).unwrap();
    // The test ELF has no valid engine version command. It must not be used
    // as a real launchable adapter just because its signed bytes are valid.
    assert!(matches!(
        supervisor
            .start_selected_external(id(1), spec(), f.trust())
            .await,
        Err(SupervisorError::Lease)
    ));
    assert!(supervisor.is_empty());
    assert_eq!(fs::read_dir(&f.runtime).unwrap().count(), 0);
    assert!(
        roxiproxy_installer::engines::models::require_no_runtime_fences(
            &f.providers.join("sing-box")
        )
        .is_ok()
    );
}

fn config_diagnostic_fixture(
    kind: EngineKind,
) -> (
    roxiproxy_core::providers::models::Profile,
    roxiproxy_core::providers::models::Credential,
) {
    use roxiproxy_core::providers::models::{
        Credential, EngineId, Profile, ProfileId, ProfileSpec, Protocol, Security, Transport,
    };
    let p = Profile {
        id: ProfileId::parse(id(1).as_str()).unwrap(),
        revision: 1,
        has_credential: true,
        spec: ProfileSpec {
            label: "config-only fixture".into(),
            engine: match kind {
                EngineKind::SingBox => EngineId::SingBox,
                EngineKind::Xray => EngineId::Xray,
            },
            protocol: Protocol::Vmess,
            host: "127.0.0.1".into(),
            port: 8443,
            transport: Transport::Tcp,
            security: Security::None,
        },
    };
    let c=Credential::new(br#"{"schema_version":1,"auth":{"kind":"vmess","uuid":"f7af8e27-47c3-4f89-847b-9ecfaeb2a462"},"transport":{"kind":"tcp"},"security":{"kind":"none"}}"#.to_vec()).unwrap();
    (p, c)
}

#[tokio::test]
async fn configuration_diagnostic_checks_only_selected_verified_binary() {
    use roxiproxy_daemon::engines::actions::validate_selected_config;
    use roxiproxy_installer::engines::actions::{VersionOperation, manage_version};
    let scratch = tempfile::tempdir().unwrap();
    // Inert executable: reports a version and checks exact argv; no sockets.
    let source = scratch.path().join("check.c");
    fs::write(&source,r#"
#include <stdio.h>
#include <string.h>
int main(int argc,char **argv){
    if(argc==2 && !strcmp(argv[1],"version")){
        puts(ENGINE_VERSION);return 0;
    }
    if(IS_XRAY && argc==5 && !strcmp(argv[1],"run") && !strcmp(argv[2],"-test") && !strcmp(argv[3],"-c")) return CHECK_STATUS;
    if(!IS_XRAY && argc==4 && !strcmp(argv[1],"check") && !strcmp(argv[2],"-c")) return CHECK_STATUS;
    return 3;
}
"#).unwrap();
    for (kind, reported, status) in [
        (EngineKind::SingBox, "1.0.0", 0),
        (EngineKind::Xray, "1.0.0", 0),
        (EngineKind::SingBox, "1.0.1", 0),
        (EngineKind::Xray, "1.0.0", 1),
    ] {
        let binary = scratch.path().join("binary");
        let text = match kind {
            EngineKind::SingBox => format!("sing-box version {reported}"),
            EngineKind::Xray => format!("Xray {reported} (fixture)"),
        };
        assert!(
            Command::new("/usr/bin/cc")
                .arg(&source)
                .arg(format!("-DENGINE_VERSION=\"{text}\""))
                .arg(format!("-DIS_XRAY={}", u8::from(kind == EngineKind::Xray)))
                .arg(format!("-DCHECK_STATUS={status}"))
                .arg("-o")
                .arg(&binary)
                .status()
                .unwrap()
                .success()
        );
        let f = Fixture::with_engine(None, Some(&binary), kind, "1.0.0");
        let (p, c) = config_diagnostic_fixture(kind);
        assert!(matches!(
            validate_selected_config(&f.providers, p, c, &f.trust, false).await,
            Err(SupervisorError::ConsentRequired)
        ));
        let (p, c) = config_diagnostic_fixture(kind);
        assert!(matches!(
            validate_selected_config(&f.providers, p, c, &f.trust, true).await,
            Err(SupervisorError::Lease)
        ));
        manage_version(&f.providers, &f.trust, VersionOperation::Select, true).unwrap();
        let (p, c) = config_diagnostic_fixture(kind);
        let result = validate_selected_config(&f.providers, p, c, &f.trust, true).await;
        if reported != "1.0.0" {
            assert!(matches!(
                result,
                Err(SupervisorError::EngineVersionMismatch)
            ));
        } else if status != 0 {
            assert!(matches!(
                result,
                Err(SupervisorError::ConfigValidationFailed)
            ));
        } else {
            let report = result.unwrap();
            assert!(report.config_valid && !report.runtime_ready);
            assert_eq!(report.version, "1.0.0");
        }
        assert!(
            roxiproxy_installer::engines::models::require_no_runtime_fences(
                &f.providers.join(kind.name())
            )
            .is_ok()
        );
        assert!(!f.runtime.exists());
    }
}

#[tokio::test]
#[ignore = "opt-in configuration-only validation of signed local sing-box snapshot"]
async fn actual_selected_sing_box_config_diagnostic() {
    use roxiproxy_daemon::engines::actions::validate_selected_config;
    use roxiproxy_installer::engines::actions::{VersionOperation, manage_version};
    let binary = Path::new("/usr/bin/sing-box");
    let output = Command::new(binary).arg("version").output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let version = text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("sing-box version ")
        .unwrap();
    let f = Fixture::with_engine(None, Some(binary), EngineKind::SingBox, version);
    manage_version(&f.providers, &f.trust, VersionOperation::Select, true).unwrap();
    let (p, c) = config_diagnostic_fixture(EngineKind::SingBox);
    let report = validate_selected_config(&f.providers, p, c, &f.trust, true)
        .await
        .unwrap();
    assert_eq!(report.version, version);
    assert!(report.config_valid && !report.runtime_ready);
    assert!(!f.runtime.exists());
    assert!(
        roxiproxy_installer::engines::models::require_no_runtime_fences(
            &f.providers.join("sing-box")
        )
        .is_ok()
    );
    println!(
        "Actual signed selected sing-box {} config-only diagnostic: PASS",
        report.version
    );
}

#[tokio::test]
async fn profile_bound_lifecycle_refuses_stale_stop_after_id_reuse() {
    use roxiproxy_core::providers::models::{ProfileId, Protocol};
    use roxiproxy_daemon::engines::{
        actions::{list_connections, stop_connection},
        models::ProfileBinding,
    };
    use roxiproxy_ipc::dto::{InstancePhase, RemoteErrorCode};
    struct Bound;
    impl LaunchSpec for Bound {
        fn profile_binding(&self) -> Option<ProfileBinding> {
            Some(ProfileBinding {
                profile_id: ProfileId::parse("00000000000000000000000000000099").unwrap(),
                revision: 7,
                protocol: Protocol::Vmess,
            })
        }
        fn args(&self, endpoint: SocketAddr, dir: &Path) -> Result<Vec<OsString>, SupervisorError> {
            Spec {
                mode: "idle",
                retries: 0,
            }
            .args(endpoint, dir)
        }
    }
    let f = Fixture::new(None);
    let mut s = f.supervisor();
    s.start(id(1), f.trust(), Box::new(Bound)).unwrap();
    let a = list_connections(&s).pop().unwrap();
    assert!(a.valid());
    assert_eq!(a.phase, InstancePhase::Starting);
    assert!(!a.listener_observed && !a.route_verified);
    assert_eq!(a.identity.revision, 7);
    let mut wrong = a.identity.clone();
    wrong.revision = 8;
    assert_eq!(
        stop_connection(&mut s, &wrong),
        Err(RemoteErrorCode::ConnectionIdentityMismatch)
    );
    stop_connection(&mut s, &a.identity).unwrap();
    let stopping = list_connections(&s).pop().unwrap();
    assert_eq!(stopping.phase, InstancePhase::Stopping);
    assert!(!stopping.listener_observed && !stopping.route_verified);
    wait_removed(&mut s, 1).await;
    assert!(list_connections(&s).is_empty());
    s.start(id(1), f.trust(), Box::new(Bound)).unwrap();
    let b = list_connections(&s).pop().unwrap();
    assert_ne!(a.identity.incarnation, b.identity.incarnation);
    assert_eq!(
        stop_connection(&mut s, &a.identity),
        Err(RemoteErrorCode::ConnectionIdentityMismatch)
    );
    assert_eq!(list_connections(&s)[0].phase, InstancePhase::Starting);
    // Actual same-UID Unix IPC exchange with the owned inert process, not a
    // simulated acknowledgment. No route or listening endpoint is exercised.
    let control = Arc::new(DaemonInstanceControl::new(s));
    let socket = f.runtime.join("connection-test.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let owned = control.clone();
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let (stream, _) = listener.accept().await.unwrap();
            roxiproxy_ipc::handlers::serve_connection_with_instances(
                stream,
                WAIT,
                roxiproxy_ipc::services::EventBus::new(),
                owned.clone(),
            )
            .await
            .unwrap();
        }
    });
    let observed = roxiproxy_ipc::adapters::list_connections(&socket, WAIT)
        .await
        .unwrap();
    assert_eq!(observed, vec![b.clone()]);
    assert!(matches!(
        roxiproxy_ipc::adapters::stop_connection(&socket, WAIT, &a.identity, true).await,
        Err(roxiproxy_ipc::errors::IpcError::Remote(
            RemoteErrorCode::ConnectionIdentityMismatch
        ))
    ));
    roxiproxy_ipc::adapters::stop_connection(&socket, WAIT, &b.identity, true)
        .await
        .unwrap();
    server.await.unwrap();
    let mut s = control.supervisor.lock().await;
    wait_removed(&mut s, 1).await;
    assert!(list_connections(&s).is_empty());
}

fn native_fixture(n: u32) -> roxiproxy_core::providers::models::Profile {
    use roxiproxy_core::providers::models::{
        EngineId, Profile, ProfileId, ProfileSpec, Protocol, Security, Transport,
    };
    Profile {
        id: ProfileId::parse(id(n).as_str()).unwrap(),
        revision: 1,
        has_credential: false,
        spec: ProfileSpec {
            label: "native diagnostic fixture".into(),
            engine: EngineId::Native,
            protocol: Protocol::Socks5,
            host: "127.0.0.1".into(),
            port: 1234,
            transport: Transport::Tcp,
            security: Security::None,
        },
    }
}

#[tokio::test]
async fn native_preparation_shares_capacity_and_shutdown_with_supervisor() {
    use roxiproxy_core::providers::models::Destination;
    use roxiproxy_daemon::engines::models::NativeSessionState;
    let f = Fixture::new(None);
    let mut s = f.supervisor();
    let mut handles = vec![];
    for n in 1..=16 {
        handles.push(
            s.prepare_native(id(n), native_fixture(n), None, true)
                .unwrap(),
        );
    }
    assert_eq!(s.native_sessions().len(), 16);
    assert!(s.snapshots().is_empty());
    assert!(!s.is_empty());
    assert!(
        s.native_sessions()
            .iter()
            .all(|v| v.state == NativeSessionState::Prepared
                && !v.listener_observed
                && !v.route_authorized
                && v.active_probes == 0)
    );
    assert!(matches!(
        s.prepare_native(id(17), native_fixture(17), None, true),
        Err(SupervisorError::Capacity)
    ));
    assert!(matches!(
        s.start(
            id(17),
            f.trust(),
            Box::new(Spec {
                mode: "idle",
                retries: 0
            })
        ),
        Err(SupervisorError::Capacity)
    ));
    assert!(matches!(
        s.prepare_native(id(1), native_fixture(1), None, true),
        Err(SupervisorError::Duplicate)
    ));
    s.stop_native(handles[0].identity()).unwrap();
    // An inert child occupies the same shared slot. No listener or route.
    s.start(
        id(1),
        f.trust(),
        Box::new(Spec {
            mode: "idle",
            retries: 0,
        }),
    )
    .unwrap();
    assert!(matches!(
        s.prepare_native(id(1), native_fixture(1), None, true),
        Err(SupervisorError::Duplicate)
    ));
    assert!(matches!(
        s.prepare_native(id(17), native_fixture(17), None, true),
        Err(SupervisorError::Capacity)
    ));
    s.stop(&id(1)).unwrap();
    wait_removed(&mut s, 1).await;
    let replacement = s
        .prepare_native(id(1), native_fixture(1), None, true)
        .unwrap();
    assert_ne!(
        replacement.identity().incarnation,
        handles[0].identity().incarnation
    );
    assert!(matches!(
        s.stop_native(handles[0].identity()),
        Err(SupervisorError::IdentityMismatch)
    ));
    s.begin_shutdown();
    s.tick().await;
    assert!(s.is_empty());
    assert!(matches!(
        s.prepare_native(id(18), native_fixture(18), None, true),
        Err(SupervisorError::Invalid)
    ));
    let dest = Destination::new("fixture.test", 443).unwrap();
    assert!(matches!(
        replacement.probe(&dest, Duration::from_secs(1), true).await,
        Err(SupervisorError::NativeSessionStopped)
    ));
    assert!(
        handles
            .iter()
            .all(|h| h.snapshot().state == NativeSessionState::Draining)
    );
    assert_eq!(fs::read_dir(&f.runtime).unwrap().count(), 0);
}

#[tokio::test]
async fn saved_native_preparation_preserves_database_and_revokes_retained_handle() {
    use roxiproxy_core::providers::{
        contracts::ProfileRepository,
        models::{Credential, Destination},
        repositories::SqliteProfiles,
    };
    use roxiproxy_daemon::engines::actions::prepare_saved_native;
    let f = Fixture::new(None);
    let data = f._root.path().join("data");
    let mut s = f.supervisor();
    let profile = native_fixture(1);
    assert!(matches!(
        prepare_saved_native(&mut s, &data, id(1), &profile.id, 1, false),
        Err(SupervisorError::ConsentRequired)
    ));
    assert!(matches!(
        prepare_saved_native(&mut s, &data, id(1), &profile.id, 1, true),
        Err(SupervisorError::ProfileUnavailable)
    ));
    assert!(!data.exists());
    let mut repo = SqliteProfiles::open(&data).unwrap();
    let secret =
        Credential::new(br#"{"username":"fixture","password":"private-fixture"}"#.to_vec())
            .unwrap();
    let saved = repo.create(&profile.spec, Some(&secret)).unwrap();
    let bad = Credential::new(b"invalid native credential".to_vec()).unwrap();
    let malformed = repo.create(&profile.spec, Some(&bad)).unwrap();
    drop(repo);
    let db = data.join("profiles/profiles.sqlite3");
    let bytes = fs::read(&db).unwrap();
    assert!(matches!(
        prepare_saved_native(&mut s, &data, id(1), &saved.id, 2, true),
        Err(SupervisorError::ProfileUnavailable)
    ));
    assert!(matches!(
        prepare_saved_native(&mut s, &data, id(1), &malformed.id, 1, true),
        Err(SupervisorError::NativeProbe(_))
    ));
    assert!(s.is_empty());
    let handle = prepare_saved_native(&mut s, &data, id(1), &saved.id, 1, true).unwrap();
    assert_eq!(handle.identity().profile.profile_id, saved.id);
    assert_eq!(handle.identity().profile.revision, 1);
    assert!(!handle.snapshot().route_authorized);
    assert_eq!(fs::read(&db).unwrap(), bytes);
    // Drop the daemon owner while retaining a clone. Revocation is synchronous.
    drop(s);
    assert!(matches!(
        handle
            .probe(
                &Destination::new("fixture.test", 443).unwrap(),
                Duration::from_secs(1),
                true
            )
            .await,
        Err(SupervisorError::NativeSessionStopped)
    ));
    assert_eq!(fs::read(db).unwrap(), bytes);
    assert_eq!(fs::read_dir(&f.runtime).unwrap().count(), 0);
}
