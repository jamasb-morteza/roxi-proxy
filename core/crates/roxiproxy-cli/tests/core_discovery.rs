#![cfg(target_os = "linux")]
use roxiproxy_ipc::{
    adapters::{read_frame, write_frame},
    dto::{RemoteErrorCode, Reply, Request, Response},
    handlers::serve_connection,
};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    time::Duration,
};
use tokio::{net::UnixListener, process::Command};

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

    fn socket(&self) -> PathBuf {
        self.runtime.join("roxiproxy/core.sock")
    }

    fn listener(&self) -> UnixListener {
        let dir = self.runtime.join("roxiproxy");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let listener = UnixListener::bind(self.socket()).unwrap();
        fs::set_permissions(self.socket(), fs::Permissions::from_mode(0o600)).unwrap();
        listener
    }

    fn candidate(&self, name: &str) -> PathBuf {
        let dir = self.home.join(".local/bin");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, "#!/bin/sh\ntouch \"$HOME/executed\"\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn config_timeout(&self) {
        let dir = self.home.join(".config/roxiproxy");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("config.toml"),
            "schema_version = 1\nlog_level = 'info'\nipc_timeout_ms = 100\n",
        )
        .unwrap();
    }

    async fn invoke(&self, args: &[&str], code: i32) -> Value {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_roxiproxy"));
        cmd.env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env("PATH", self.home.join(".local/bin"));
        for name in [
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
        ] {
            cmd.env_remove(name);
        }
        let output = cmd
            .args(args)
            .arg("--json")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["ok"], code == 0);
        result
    }
}

#[tokio::test]
async fn candidate_is_not_executed_and_not_claimed_verified() {
    let f = Fixture::new();
    let path = f.candidate("roxiproxy-daemon");
    f.candidate("roxiproxy");
    let result = f.invoke(&["discover"], 0).await;
    assert_eq!(result["data"]["installation"], "candidate");
    let found = &result["data"]["daemon"][0];
    assert_eq!(found["path"], path.to_str().unwrap());
    assert_eq!(found["source"], "user_install");
    assert_eq!(found["identity_verified"], false);
    assert!(found["package_version"].is_null());
    assert!(!f.home.join("executed").exists());
    assert!(!f.runtime.join("roxiproxy").exists());
}

#[tokio::test]
async fn stopped_candidate_and_missing_ping_are_distinct() {
    let f = Fixture::new();
    let initial = f.invoke(&["status"], 0).await;
    assert_eq!(
        initial["data"]["daemon"],
        if initial["data"]["installation"]["daemon"]
            .as_array()
            .unwrap()
            .is_empty()
        {
            "missing"
        } else {
            "stopped"
        }
    );
    f.candidate("roxiproxy-daemon");
    let stopped = f.invoke(&["status"], 0).await;
    assert_eq!(stopped["data"]["daemon"], "stopped");
    assert_eq!(stopped["data"]["running"], false);
    assert_eq!(stopped["data"]["ready"], false);
    assert_eq!(
        f.invoke(&["ping"], 1).await["error"]["code"],
        "CORE_NOT_RUNNING"
    );
}

#[tokio::test]
async fn live_handshake_status_doctor_and_ping() {
    let f = Fixture::new();
    let listener = f.listener();
    let task = tokio::spawn(async move {
        for _ in 0..3 {
            let (stream, _) = listener.accept().await.unwrap();
            serve_connection(stream, Duration::from_secs(3))
                .await
                .unwrap();
        }
    });
    let status = f.invoke(&["status"], 0).await;
    assert_eq!(status["data"]["daemon"], "healthy");
    assert_eq!(status["data"]["running"], true);
    assert_eq!(status["data"]["ready"], true);
    assert_eq!(status["data"]["peer"]["protocol_version"], 1);
    assert_eq!(
        status["data"]["peer"]["core_version"],
        roxiproxy_core::CORE_VERSION
    );
    assert_eq!(f.invoke(&["doctor"], 0).await["data"]["ready"], true);
    assert_eq!(f.invoke(&["ping"], 0).await["data"]["product"], "RoxiProxy");
    task.await.unwrap();
}

#[tokio::test]
async fn incompatible_version_is_not_healthy() {
    let f = Fixture::new();
    let listener = f.listener();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request: Request = read_frame(&mut stream, Duration::from_secs(2))
            .await
            .unwrap();
        write_frame(
            &mut stream,
            &Response {
                id: request.id,
                body: Reply::Error {
                    code: RemoteErrorCode::IncompatibleVersion,
                },
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    });
    let result = f.invoke(&["status"], 0).await;
    assert_eq!(result["data"]["daemon"], "incompatible");
    assert_eq!(result["data"]["error_code"], "INCOMPATIBLE_VERSION");
    assert_eq!(result["data"]["ready"], false);
    task.await.unwrap();
}

#[tokio::test]
async fn unresponsive_socket_is_not_stopped_or_healthy() {
    let f = Fixture::new();
    f.config_timeout();
    let listener = f.listener();
    let task = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let result = f.invoke(&["status"], 0).await;
    assert_eq!(result["data"]["daemon"], "unresponsive");
    assert!(result["data"]["running"].is_null());
    assert_eq!(result["data"]["error_code"], "IPC_TIMEOUT");
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn stale_socket_is_not_healthy_and_is_not_removed() {
    let f = Fixture::new();
    f.candidate("roxiproxy-daemon");
    drop(f.listener());
    let result = f.invoke(&["status"], 0).await;
    assert_eq!(result["data"]["daemon"], "stopped");
    assert_eq!(result["data"]["error_code"], "IPC_NOT_LISTENING");
    assert!(f.socket().exists());
}

#[tokio::test]
async fn unsafe_runtime_and_socket_are_rejected_without_connection() {
    let f = Fixture::new();
    let listener = f.listener();
    fs::set_permissions(f.socket(), fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(
        f.invoke(&["status"], 0).await["data"]["daemon"],
        "unsafe_runtime"
    );
    fs::set_permissions(f.socket(), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(
        f.runtime.join("roxiproxy"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert_eq!(
        f.invoke(&["status"], 0).await["data"]["daemon"],
        "unsafe_runtime"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn symlink_socket_is_not_followed() {
    let f = Fixture::new();
    let dir = f.runtime.join("roxiproxy");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let target = f.home.join("target");
    fs::write(&target, "keep").unwrap();
    symlink(&target, f.socket()).unwrap();
    assert_eq!(
        f.invoke(&["status"], 0).await["data"]["daemon"],
        "unsafe_runtime"
    );
    assert_eq!(fs::read_to_string(target).unwrap(), "keep");
}

#[tokio::test]
async fn events_command_collects_snapshot_and_cancels() {
    use roxiproxy_ipc::{handlers::serve_connection_with_events, services::EventBus};
    let f = Fixture::new();
    let listener = f.listener();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve_connection_with_events(stream, Duration::from_secs(3), EventBus::new())
            .await
            .unwrap();
    });
    let result = f.invoke(&["events"], 0).await;
    assert_eq!(result["data"]["cancelled"], true);
    assert_eq!(result["data"]["events"][0]["phase"], "ready");
    assert_eq!(result["data"]["events"][0]["schema_version"], 1);
    server.await.unwrap();
}

#[tokio::test]
async fn events_without_daemon_is_structured_error() {
    let f = Fixture::new();
    assert_eq!(
        f.invoke(&["events"], 1).await["error"]["code"],
        "EVENT_SOCKET_UNAVAILABLE"
    );
}

#[tokio::test]
async fn engine_candidates_are_read_only_and_never_runnable() {
    let f = Fixture::new();
    let candidate = f.candidate("xray");
    let result = f.invoke(&["engines"], 0).await;
    let data = &result["data"];
    assert_eq!(data["catalog"]["schema_version"], 1);
    let observations = data["observations"].as_array().unwrap();
    assert_eq!(observations.len(), 9);
    let xray = observations.iter().find(|e| e["engine"] == "xray").unwrap();
    assert_eq!(xray["state"], "candidate_detected");
    assert_eq!(xray["candidates"][0]["path"], candidate.to_str().unwrap());
    assert_eq!(xray["candidates"][0]["identity_verified"], false);
    assert!(
        observations
            .iter()
            .all(|e| e["runnable"] == false && e["managed_install_verified"] == false)
    );
    assert!(!f.home.join("executed").exists());
    assert!(!f.home.join(".local/share/roxiproxy").exists());
    let result = f.invoke(&["providers"], 0).await;
    assert_eq!(result["data"]["engines"].as_array().unwrap().len(), 9);
    assert!(
        result["data"]["providers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["adapter_implemented"] == false)
    );
}

#[tokio::test]
async fn native_probe_cli_requires_consent_and_exact_revision_without_fallback() {
    use roxiproxy_core::providers::{
        contracts::ProfileRepository,
        models::{Credential, EngineId, ProfileSpec, Protocol, Security, Transport},
        repositories::SqliteProfiles,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };
    let f = Fixture::new();
    let missing = "00000000000000000000000000000001";
    let args = [
        "probe-native",
        missing,
        "--revision",
        "1",
        "--host",
        "127.0.0.1",
    ];
    let result = f.invoke(&args, 1).await;
    assert_eq!(result["error"]["code"], "CONSENT_REQUIRED");
    assert!(!f.home.join(".local/share/roxiproxy").exists());
    let result = f.invoke(&[&args[..], &["--consent"]].concat(), 1).await;
    assert_eq!(result["error"]["code"], "PROVIDER_STORAGE_ERROR");
    assert!(!f.home.join(".local/share/roxiproxy").exists());
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data = f.home.join(".local/share/roxiproxy");
    let mut repo = SqliteProfiles::open(&data).unwrap();
    let secret =
        Credential::new(br#"{"username":"qa","password":"probe-secret"}"#.to_vec()).unwrap();
    let p = repo
        .create(
            &ProfileSpec {
                label: "fixture".into(),
                engine: EngineId::Native,
                protocol: Protocol::Socks5,
                host: "127.0.0.1".into(),
                port: proxy.local_addr().unwrap().port(),
                transport: Transport::Tcp,
                security: Security::None,
            },
            Some(&secret),
        )
        .unwrap();
    drop(repo);
    let bytes = fs::read(data.join("profiles/profiles.sqlite3")).unwrap();
    let port = destination.local_addr().unwrap().port().to_string();
    let result = f
        .invoke(
            &[
                "probe-native",
                p.id.as_str(),
                "--revision",
                "2",
                "--host",
                "127.0.0.1",
                "--port",
                &port,
                "--consent",
            ],
            1,
        )
        .await;
    assert_eq!(result["error"]["code"], "PROFILE_CONFLICT");
    assert!(
        timeout(Duration::from_millis(100), proxy.accept())
            .await
            .is_err()
    );
    let task = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 2]);
        stream.write_all(&[5, 0]).await.unwrap();
    });
    let result = f
        .invoke(
            &[
                "probe-native",
                p.id.as_str(),
                "--revision",
                "1",
                "--host",
                "127.0.0.1",
                "--port",
                &port,
                "--consent",
            ],
            1,
        )
        .await;
    assert_eq!(result["error"]["code"], "PROXY_AUTH_FAILED");
    assert!(!result.to_string().contains("probe-secret"));
    task.await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), destination.accept())
            .await
            .is_err()
    );
    assert_eq!(
        fs::read(data.join("profiles/profiles.sqlite3")).unwrap(),
        bytes
    );
}

#[tokio::test]
async fn profiles_cli_rejects_bad_cursor_and_legacy_server() {
    let f = Fixture::new();
    assert_eq!(
        f.invoke(&["profiles", "--after", "bad"], 1).await["error"]["code"],
        "INVALID_PROFILE_CURSOR"
    );
    let listener = f.listener();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve_connection(stream, Duration::from_secs(3))
            .await
            .unwrap();
    });
    assert_eq!(
        f.invoke(&["profiles"], 1).await["error"]["code"],
        "PROFILE_PROTOCOL_UNSUPPORTED"
    );
    task.await.unwrap();
}

#[tokio::test]
async fn connection_cli_requires_consent_before_ipc() {
    let f = Fixture::new();
    let id = "00000000000000000000000000000001";
    let args = [
        "stop-connection",
        id,
        "--incarnation",
        id,
        "--profile-id",
        id,
        "--revision",
        "1",
    ];
    assert_eq!(
        f.invoke(&args, 1).await["error"]["code"],
        "CONSENT_REQUIRED"
    );
    let bad = [
        "stop-connection",
        id,
        "--incarnation",
        "bad",
        "--profile-id",
        id,
        "--revision",
        "1",
        "--consent",
    ];
    assert_eq!(
        f.invoke(&bad, 1).await["error"]["code"],
        "INVALID_CONNECTION_IDENTITY"
    );
    assert!(!f.runtime.join("roxiproxy").exists());
    let listener = f.listener();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve_connection(stream, Duration::from_secs(3))
            .await
            .unwrap();
    });
    assert_eq!(
        f.invoke(&["connections"], 1).await["error"]["code"],
        "CONNECTION_PROTOCOL_UNSUPPORTED"
    );
    task.await.unwrap();
}

#[tokio::test]
async fn native_diagnostic_cli_checks_consent_and_exact_protocol() {
    let f = Fixture::new();
    let id = "00000000000000000000000000000001";
    let args = [
        "native-diagnostic",
        "start",
        id,
        "--profile-id",
        id,
        "--revision",
        "1",
        "--host",
        "127.0.0.1",
        "--port",
        "443",
    ];
    assert_eq!(
        f.invoke(&args, 1).await["error"]["code"],
        "CONSENT_REQUIRED"
    );
    let bad = [
        "native-diagnostic",
        "start",
        id,
        "--profile-id",
        id,
        "--revision",
        "1",
        "--host",
        "http://fixture.test",
        "--consent",
    ];
    assert_eq!(
        f.invoke(&bad, 1).await["error"]["code"],
        "INVALID_DIAGNOSTIC_ARGUMENTS"
    );
    assert!(!f.runtime.join("roxiproxy").exists());
    let listener = f.listener();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve_connection(stream, Duration::from_secs(3))
            .await
            .unwrap();
    });
    assert_eq!(
        f.invoke(&["native-diagnostic", "list"], 1).await["error"]["code"],
        "DIAGNOSTIC_PROTOCOL_UNSUPPORTED"
    );
    task.await.unwrap();
}

#[tokio::test]
async fn opted_in_native_probe_history_records_actual_local_refusal_without_fallback() {
    use roxiproxy_core::providers::{
        contracts::ProfileRepository,
        models::{EngineId, ProfileSpec, Protocol, Security, Transport},
        repositories::SqliteProfiles,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    let f = Fixture::new();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data = f.home.join(".local/share/roxiproxy");
    let mut repo = SqliteProfiles::open(&data).unwrap();
    let p = repo
        .create(
            &ProfileSpec {
                label: "QA".into(),
                engine: EngineId::Native,
                protocol: Protocol::Socks5,
                host: "127.0.0.1".into(),
                port: proxy.local_addr().unwrap().port(),
                transport: Transport::Tcp,
                security: Security::None,
            },
            None,
        )
        .unwrap();
    repo.initialize_groups().unwrap();
    repo.initialize_subscriptions().unwrap();
    repo.initialize_subscription_history().unwrap();
    repo.initialize_refresh_policy().unwrap();
    repo.initialize_detached_references().unwrap();
    drop(repo);
    let query = [
        "profile",
        "probe-history",
        p.id.as_str(),
        "--revision",
        "1",
        "--host",
        "fixture.invalid",
    ];
    assert_eq!(
        f.invoke(&query, 1).await["error"]["code"],
        "PROVIDER_SCHEMA_UNSUPPORTED"
    );
    assert_eq!(
        f.invoke(&["profile", "init-probe-history"], 1).await["error"]["code"],
        "CONSENT_REQUIRED"
    );
    assert_eq!(
        f.invoke(&["profile", "init-probe-history", "--consent"], 0)
            .await["data"]["schema_version"],
        7
    );
    let args = [
        "probe-native",
        p.id.as_str(),
        "--revision",
        "1",
        "--host",
        "fixture.invalid",
    ];
    assert_eq!(
        f.invoke(&args, 1).await["error"]["code"],
        "CONSENT_REQUIRED"
    );
    assert!(
        f.invoke(&query, 0).await["data"]["attempts"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let task = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 255]).await.unwrap();
    });
    let outcome = f.invoke(&[&args[..], &["--consent"]].concat(), 1).await;
    task.await.unwrap();
    let history = f.invoke(&query, 0).await;
    assert_eq!(history["data"]["freshness"], "recent_failure");
    assert_eq!(history["data"]["route_authorized"], false);
    assert_eq!(
        history["data"]["latest"]["error_code"],
        outcome["error"]["code"]
    );
    assert_eq!(history["data"]["latest"]["status"], serde_json::Value::Null);
    assert_eq!(
        history["data"]["latest"]["latency_ms"],
        serde_json::Value::Null
    );
    assert_eq!(history["data"]["attempts"].as_array().unwrap().len(), 1);
    let before = fs::read(data.join("profiles/profiles.sqlite3")).unwrap();
    let other = f
        .invoke(
            &[
                "profile",
                "probe-history",
                p.id.as_str(),
                "--revision",
                "1",
                "--host",
                "other.fixture.invalid",
            ],
            0,
        )
        .await;
    assert_eq!(other["data"]["freshness"], "unchecked");
    assert_eq!(
        fs::read(data.join("profiles/profiles.sqlite3")).unwrap(),
        before
    );
}
