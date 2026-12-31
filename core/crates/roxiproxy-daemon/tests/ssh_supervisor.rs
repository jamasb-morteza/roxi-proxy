#![cfg(target_os = "linux")]
use roxiproxy_core::providers::{
    adapters::native::NativeConnector,
    contracts::TunnelConnector,
    models::{
        Credential, Destination, EngineId, Profile, ProfileId, ProfileSpec, Protocol, Security,
        Transport,
    },
};
use roxiproxy_daemon::engines::{
    actions::Supervisor,
    models::{InstanceId, InstanceSnapshot, InstanceState, LaunchSpec, SshLaunch},
};
use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, sleep, timeout},
};

fn key(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    assert!(
        Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", ""])
            .arg("-f")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    path
}
fn pubkey(path: &Path) -> String {
    fs::read_to_string(path.with_extension("pub"))
        .unwrap()
        .split_ascii_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}
fn id(n: u32) -> InstanceId {
    InstanceId::parse(&format!("{n:032x}")).unwrap()
}
fn profile(port: u16) -> Profile {
    Profile {
        id: ProfileId::parse(id(99).as_str()).unwrap(),
        revision: 1,
        has_credential: true,
        spec: ProfileSpec {
            label: "SSH QA".into(),
            engine: EngineId::OpenSsh,
            protocol: Protocol::Ssh,
            host: "127.0.0.1".into(),
            port,
            security: Security::None,
            transport: Transport::Tcp,
        },
    }
}
fn credential(user: &str, host: &str, auth: serde_json::Value) -> Credential {
    Credential::new(
        serde_json::to_vec(
            &serde_json::json!({"username":user,"host_key":host,"authentication":auth}),
        )
        .unwrap(),
    )
    .unwrap()
}
fn private(path: &Path) -> serde_json::Value {
    serde_json::json!({"kind":"private_key","path":path})
}
struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn scratch(root: &Path) -> PathBuf {
    let rt = root.join("runtime");
    fs::create_dir(&rt).unwrap();
    fs::set_permissions(&rt, fs::Permissions::from_mode(0o700)).unwrap();
    rt.join("roxiproxy")
}
async fn observe(s: &mut Supervisor, n: u32, state: InstanceState) -> InstanceSnapshot {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        s.tick().await;
        let actual = s.snapshots();
        if let Some(i) = actual.iter().find(|i| i.id == id(n) && i.state == state) {
            return i.clone();
        }
        assert!(
            Instant::now() < deadline,
            "wanted {state:?}, actual {actual:?}"
        );
        sleep(Duration::from_millis(25)).await;
    }
}
async fn remove(s: &mut Supervisor, n: u32) {
    s.stop(&id(n)).unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while s.snapshots().iter().any(|i| i.id == id(n)) {
        s.tick().await;
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(25)).await;
    }
}
#[test]
fn pinned_credentials_and_arguments_are_strict() {
    let root = tempfile::tempdir().unwrap();
    let host = pubkey(&key(root.path(), "host"));
    let path = key(root.path(), "client");
    let p = profile(2222);
    let valid = credential("qa", &host, private(&path));
    let launch = SshLaunch::new(&p, &valid, 0).unwrap();
    let dir = root.path().join("instance");
    fs::create_dir(&dir).unwrap();
    let args = launch
        .args("127.0.0.1:12345".parse().unwrap(), &dir)
        .unwrap();
    for flag in [
        "-F",
        "/dev/null",
        "-N",
        "-T",
        "-oStrictHostKeyChecking=yes",
        "-oProxyCommand=none",
        "-oIdentityAgent=none",
        "-oForwardAgent=no",
        "127.0.0.1:12345",
    ] {
        assert!(args.iter().any(|a| a == flag), "missing {flag}");
    }
    assert_eq!(
        fs::read_to_string(dir.join("known_hosts")).unwrap(),
        format!("roxiproxy-pinned {host}\n")
    );
    assert_eq!(
        fs::metadata(dir.join("known_hosts"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    for user in ["-bad", "user@host", "user\n"] {
        assert!(SshLaunch::new(&p, &credential(user, &host, private(&path)), 0).is_err());
    }
    for bad in [
        format!("{host}\n"),
        "ssh-ed25519 AAAA".into(),
        "ssh-rsa AAAA".into(),
    ] {
        assert!(SshLaunch::new(&p, &credential("qa", &bad, private(&path)), 0).is_err());
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(SshLaunch::new(&p, &valid, 0).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(SshLaunch::new(&p, &credential("qa", &host, private(&link)), 0).is_err());
    assert!(SshLaunch::new(&p, &valid, 4).is_err());
}
async fn through(endpoint: SocketAddr, target: SocketAddr) {
    let mut p = profile(endpoint.port());
    p.spec.engine = EngineId::Native;
    p.spec.protocol = Protocol::Socks5;
    p.has_credential = false;
    let mut stream = NativeConnector::new()
        .open_tunnel(
            &p,
            None,
            &Destination::new("127.0.0.1", target.port()).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    stream.write_all(b"roxiproxy-ssh-qa").await.unwrap();
    let mut response = [0; 16];
    timeout(Duration::from_secs(3), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, b"roxiproxy-ssh-qa");
}
#[tokio::test]
#[ignore = "opt-in: requires local OpenSSH server, keygen, agent and a nonroot account"]
async fn actual_ssh_key_agent_host_pin_and_lifecycle() {
    assert!(!rustix::process::geteuid().is_root());
    let root = tempfile::Builder::new()
        .prefix(".roxi-ssh-qa-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::var_os("HOME").unwrap())
        .unwrap();
    let user = String::from_utf8(
        Command::new("/usr/bin/id")
            .arg("-un")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let host = key(root.path(), "host");
    let client = key(root.path(), "client");
    let wrong = key(root.path(), "wrong");
    let pin = pubkey(&host);
    let authorized = root.path().join("authorized_keys");
    fs::write(&authorized, format!("{}\n", pubkey(&client))).unwrap();
    fs::set_permissions(&authorized, fs::Permissions::from_mode(0o600)).unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = target.local_addr().unwrap();
    let relay = tokio::spawn(async move {
        loop {
            let (mut s, _) = target.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0; 16];
                if s.read_exact(&mut b).await.is_ok() {
                    let _ = s.write_all(&b).await;
                }
            });
        }
    });
    let reserve = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserve.local_addr().unwrap().port();
    let cfg = root.path().join("sshd.conf");
    let log = root.path().join("sshd.log");
    fs::write(&cfg,format!("Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}/sshd.pid\nAuthorizedKeysFile {}\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nPermitRootLogin no\nAllowUsers {user}\nStrictModes yes\nAllowTcpForwarding local\nPermitOpen {dest}\nAllowAgentForwarding no\nX11Forwarding no\nPermitTTY no\nLogLevel VERBOSE\n",host.display(),root.path().display(),authorized.display())).unwrap();
    let log_file = fs::File::create(&log).unwrap();
    drop(reserve);
    let mut server = ChildGuard(
        Command::new("/usr/bin/sshd")
            .args(["-D", "-e", "-f"])
            .arg(&cfg)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log_file)
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "sshd exited: {}",
            fs::read_to_string(&log).unwrap()
        );
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(25)).await;
    }
    let socket = root.path().join("agent.sock");
    let mut agent = ChildGuard(
        Command::new("/usr/bin/ssh-agent")
            .args(["-D", "-a"])
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(5);
    while !socket.exists() {
        assert!(agent.0.try_wait().unwrap().is_none() && Instant::now() < until);
        sleep(Duration::from_millis(25)).await;
    }
    assert!(
        Command::new("/usr/bin/ssh-add")
            .env("SSH_AUTH_SOCK", &socket)
            .arg(&client)
            .output()
            .unwrap()
            .status
            .success()
    );
    let rt = scratch(root.path());
    let mut s = Supervisor::new(
        PathBuf::from(env!("CARGO_BIN_EXE_roxiproxy-daemon")),
        rt.clone(),
        root.path().join("providers"),
    )
    .unwrap();
    let p = profile(port);
    let a = credential(&user, &pin, private(&client));
    let b = credential(
        &user,
        &pin,
        serde_json::json!({"kind":"agent","socket":socket,"identity":pubkey(&client)}),
    );
    use roxiproxy_core::providers::{contracts::ProfileRepository, repositories::SqliteProfiles};
    use roxiproxy_daemon::engines::{actions::start_saved_ssh, errors::SupervisorError};
    let data = root.path().join("profile-data");
    let mut repo = SqliteProfiles::open(&data).unwrap();
    let pa = repo.create(&p.spec, Some(&a)).unwrap();
    let pb = repo.create(&p.spec, Some(&b)).unwrap();
    drop(repo);
    let db = data.join("profiles/profiles.sqlite3");
    let db_bytes = fs::read(&db).unwrap();
    assert!(matches!(
        start_saved_ssh(&mut s, &data, id(1), &pa.id, 1, 1, false),
        Err(SupervisorError::ConsentRequired)
    ));
    assert!(matches!(
        start_saved_ssh(&mut s, &data, id(1), &pa.id, 2, 1, true),
        Err(SupervisorError::ProfileUnavailable)
    ));
    assert!(s.is_empty());
    start_saved_ssh(&mut s, &data, id(1), &pa.id, 1, 1, true).unwrap();
    start_saved_ssh(&mut s, &data, id(2), &pb.id, 1, 0, true).unwrap();
    assert_eq!(fs::read(&db).unwrap(), db_bytes);
    let ready = async {
        let a = observe(&mut s, 1, InstanceState::EndpointVerified).await;
        let b = observe(&mut s, 2, InstanceState::EndpointVerified).await;
        (a, b)
    };
    let (a_ready, b_ready) = ready.await;
    assert_ne!(a_ready.endpoint, b_ready.endpoint);
    assert_ne!(a_ready.pid, b_ready.pid);
    through(a_ready.endpoint.unwrap(), dest).await;
    through(b_ready.endpoint.unwrap(), dest).await;
    println!("Actual OpenSSH private key and pinned agent routes, independent endpoints: PASS");
    let wrong_pin = credential(&user, &pubkey(&wrong), private(&client));
    s.start_ssh(id(3), SshLaunch::new(&p, &wrong_pin, 0).unwrap())
        .unwrap();
    assert!(
        observe(&mut s, 3, InstanceState::Failed)
            .await
            .endpoint
            .is_none()
    );
    remove(&mut s, 3).await;
    let wrong_client = credential(&user, &pin, private(&wrong));
    s.start_ssh(id(4), SshLaunch::new(&p, &wrong_client, 0).unwrap())
        .unwrap();
    assert!(
        observe(&mut s, 4, InstanceState::Failed)
            .await
            .endpoint
            .is_none()
    );
    remove(&mut s, 4).await;
    // Kill only the fixture client process; bounded restart revalidates the pin.
    use rustix::process::{Pid, Signal, kill_process};
    kill_process(
        Pid::from_raw(a_ready.pid.unwrap() as i32).unwrap(),
        Signal::KILL,
    )
    .unwrap();
    observe(&mut s, 1, InstanceState::RestartWaiting).await;
    let restarted = observe(&mut s, 1, InstanceState::EndpointVerified).await;
    assert_eq!(restarted.restarts, 1);
    assert_ne!(a_ready.pid, restarted.pid);
    through(restarted.endpoint.unwrap(), dest).await;
    remove(&mut s, 1).await;
    assert!(
        TcpStream::connect(restarted.endpoint.unwrap())
            .await
            .is_err()
    );
    through(b_ready.endpoint.unwrap(), dest).await;
    use roxiproxy_daemon::engines::handlers::DaemonInstanceControl;
    use roxiproxy_ipc::{
        adapters::{list_instances, stop_instance},
        handlers::serve_connection_with_instances,
        services::EventBus,
    };
    let control = std::sync::Arc::new(DaemonInstanceControl::new(s));
    let path = rt.join("test.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let owned = control.clone();
    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            serve_connection_with_instances(
                stream,
                Duration::from_secs(2),
                EventBus::new(),
                owned.clone(),
            )
            .await
            .unwrap();
        }
    });
    let list = list_instances(&path, Duration::from_secs(2)).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].engine, "openssh");
    assert_eq!(list[0].endpoint, b_ready.endpoint);
    stop_instance(&path, Duration::from_secs(2), id(2).as_str())
        .await
        .unwrap();
    server_task.await.unwrap();
    let mut s = control.supervisor.lock().await;
    let until = Instant::now() + Duration::from_secs(5);
    while !s.is_empty() {
        s.tick().await;
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(25)).await;
    }
    fs::remove_file(path).unwrap();
    assert_eq!(fs::read_dir(&rt).unwrap().count(), 0);
    assert!(!root.path().join("providers").exists());
    assert_eq!(fs::read(&db).unwrap(), db_bytes);
    println!(
        "Actual saved encrypted-profile start, revision/consent gates, authenticated IPC list/stop: PASS"
    );
    relay.abort();
    let _ = relay.await;
    println!(
        "Actual host pin rejection, wrong client key, restart, stop isolation and cleanup: PASS"
    );
}

#[test]
fn ssh_password_launch_uses_askpass_keeps_host_pin_and_wipes_secret_on_verified() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let mut raw_key = Vec::with_capacity(51);
    raw_key.extend_from_slice(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20");
    raw_key.extend_from_slice(&[0x55; 32]);
    let host_key = format!("ssh-ed25519 {}", STANDARD.encode(raw_key));
    let secret = "s3cr3t'ssh$pass!";

    // Reject empty and control-character passwords.
    for bad in ["", "line1\nline2", "has\0nul"] {
        assert!(
            SshLaunch::new(
                &profile(22),
                &credential(
                    "ops",
                    &host_key,
                    serde_json::json!({ "kind": "password", "password": bad })
                ),
                0
            )
            .is_err()
        );
    }

    let launch = SshLaunch::new(
        &profile(2222),
        &credential(
            "ops",
            &host_key,
            serde_json::json!({ "kind": "password", "password": secret }),
        ),
        1,
    )
    .unwrap();
    let endpoint: SocketAddr = "127.0.0.1:41234".parse().unwrap();
    let args = launch.args(endpoint, &root).unwrap();
    let arg_strings: Vec<_> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(arg_strings.iter().all(|a| !a.contains(secret)));
    for required in [
        "-oStrictHostKeyChecking=yes",
        "-oHostKeyAlias=roxiproxy-pinned",
        "-oHostKeyAlgorithms=ssh-ed25519",
        "-oBatchMode=no",
        "-oPubkeyAuthentication=no",
        "-oPasswordAuthentication=yes",
        "-oKbdInteractiveAuthentication=yes",
        "-oPreferredAuthentications=password,keyboard-interactive",
        "-oNumberOfPasswordPrompts=1",
    ] {
        assert!(
            arg_strings.iter().any(|a| a == required),
            "missing ssh arg {required}: {arg_strings:?}"
        );
    }

    let daemon_bin = Path::new(env!("CARGO_BIN_EXE_roxiproxy-daemon"));
    let extra_env = launch.child_env(daemon_bin, &root).unwrap();
    assert_eq!(extra_env.len(), 3);
    assert!(
        extra_env
            .iter()
            .all(|(_, v)| !v.to_string_lossy().contains(secret))
    );
    let askpass_path = root.join("askpass");
    let secret_path = root.join("askpass.secret");
    assert_eq!(
        fs::metadata(&askpass_path).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    assert_eq!(
        fs::metadata(&secret_path).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert!(
        !fs::read_to_string(&askpass_path).unwrap().contains(secret),
        "askpass script must never embed plaintext password"
    );

    // Execute the real askpass script -> real `roxiproxy-daemon --ssh-askpass`.
    let out = Command::new(&askpass_path).env_clear().output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("{secret}\n")
    );

    // Unsafe permissions and symlinks must be rejected by --ssh-askpass.
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        !Command::new(&askpass_path)
            .env_clear()
            .status()
            .unwrap()
            .success()
    );
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap();

    let symlink_path = root.join("link.secret");
    std::os::unix::fs::symlink(&secret_path, &symlink_path).unwrap();
    assert!(
        !Command::new(daemon_bin)
            .args(["--ssh-askpass", symlink_path.to_str().unwrap()])
            .env_clear()
            .status()
            .unwrap()
            .success()
    );

    // endpoint_verified wipes both askpass files.
    launch.endpoint_verified(&root).unwrap();
    assert!(!secret_path.exists());
    assert!(!askpass_path.exists());

    // Modern 3072-bit ssh-rsa host key uses rsa-sha2-512,rsa-sha2-256 (never SHA-1).
    let mut rsa_raw = Vec::new();
    let name = b"ssh-rsa";
    let exp = [0x01u8, 0x00, 0x01];
    rsa_raw.extend_from_slice(&(name.len() as u32).to_be_bytes());
    rsa_raw.extend_from_slice(name);
    rsa_raw.extend_from_slice(&(exp.len() as u32).to_be_bytes());
    rsa_raw.extend_from_slice(&exp);
    let mut modulus = vec![0x80u8];
    modulus.resize(384, 0x66);
    rsa_raw.extend_from_slice(&((modulus.len() + 1) as u32).to_be_bytes());
    rsa_raw.push(0);
    rsa_raw.extend_from_slice(&modulus);
    let rsa_host_key = format!("ssh-rsa {}", STANDARD.encode(rsa_raw));
    let rsa_dir = tempfile::tempdir().unwrap();
    let rsa_root = rsa_dir.path().canonicalize().unwrap();
    fs::set_permissions(&rsa_root, fs::Permissions::from_mode(0o700)).unwrap();
    let rsa_launch = SshLaunch::new(
        &profile(9011),
        &credential(
            "root",
            &rsa_host_key,
            serde_json::json!({ "kind": "password", "password": secret }),
        ),
        0,
    )
    .unwrap();
    let rsa_args: Vec<_> = rsa_launch
        .args(endpoint, &rsa_root)
        .unwrap()
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(
        rsa_args
            .iter()
            .any(|a| a == "-oHostKeyAlgorithms=rsa-sha2-512,rsa-sha2-256"),
        "expected rsa-sha2 host key algorithms, got {rsa_args:?}"
    );
    assert!(rsa_args.iter().all(|a| a != "-oHostKeyAlgorithms=ssh-rsa"));
}
