use super::*;
use crate::engines::models::ListenerHealthPhase;
use roxiproxy_core::providers::models::{
    EngineId, ProfileId, ProfileSpec, Protocol, Security, Transport,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use std::{net::SocketAddr, path::Path, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::TcpListener,
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
const WAIT: Duration = Duration::from_secs(5);

async fn header(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut raw = vec![];
    while !raw.ends_with(b"\r\n\r\n") {
        assert!(raw.len() < 8192);
        raw.push(stream.read_u8().await.unwrap());
    }
    String::from_utf8(raw).unwrap()
}
async fn relay(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    protocol: Protocol,
    dest: SocketAddr,
) {
    if protocol == Protocol::Socks5 {
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 2]);
        stream.write_all(&[5, 2]).await.unwrap();
        let mut credentials = [0; 14];
        stream.read_exact(&mut credentials).await.unwrap();
        assert_eq!(&credentials, b"\x01\x02qa\x09p@ss:word");
        stream.write_all(&[1, 0]).await.unwrap();
        let mut req = [0; 5];
        stream.read_exact(&mut req).await.unwrap();
        assert_eq!(req, [5, 1, 0, 3, 11]);
        let mut host = [0; 11];
        stream.read_exact(&mut host).await.unwrap();
        assert_eq!(&host, b"target.test");
        assert_eq!(stream.read_u16().await.unwrap(), dest.port());
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
    } else {
        let req = header(&mut stream).await;
        assert!(req.starts_with(&format!("CONNECT target.test:{} HTTP/1.1\r\n", dest.port())));
        assert!(req.contains("Proxy-Authorization: Basic cWE6cEBzczp3b3Jk\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
    }
    // Proxy-side resolution deliberately maps the unresolvable test name
    // to the fixture endpoint. The connector must not resolve target.test.
    let mut target = TcpStream::connect(dest).await.unwrap();
    copy_bidirectional(&mut stream, &mut target).await.unwrap();
}
struct TlsFixture {
    _root: tempfile::TempDir,
    ca_der: Vec<u8>,
    server: Arc<ServerConfig>,
}
impl TlsFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        fn openssl(dir: &Path, args: &[&str]) {
            let output = std::process::Command::new("/usr/bin/openssl")
                .args(args)
                .current_dir(dir)
                .output()
                .unwrap();
            assert!(output.status.success(), "openssl fixture generation failed");
        }
        let dir = root.path();
        openssl(
            dir,
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=RoxiProxy QA CA",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
        openssl(
            dir,
            &[
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=target.test",
                "-keyout",
                "server.key",
                "-out",
                "server.csr",
            ],
        );
        std::fs::write(dir.join("extensions"),"subjectAltName=DNS:target.test,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n").unwrap();
        openssl(
            dir,
            &[
                "x509",
                "-req",
                "-in",
                "server.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                "server.pem",
                "-days",
                "1",
                "-extfile",
                "extensions",
            ],
        );
        openssl(
            dir,
            &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"],
        );
        openssl(
            dir,
            &[
                "x509",
                "-in",
                "server.pem",
                "-outform",
                "DER",
                "-out",
                "server.der",
            ],
        );
        openssl(
            dir,
            &[
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                "server.key",
                "-outform",
                "DER",
                "-out",
                "server.der.key",
            ],
        );
        let ca_der = std::fs::read(dir.join("ca.der")).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cert = CertificateDer::from(std::fs::read(dir.join("server.der")).unwrap());
        let key =
            PrivateKeyDer::try_from(std::fs::read(dir.join("server.der.key")).unwrap()).unwrap();
        let server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        Self {
            _root: root,
            ca_der,
            server: Arc::new(server),
        }
    }
}

fn session(addr: SocketAddr, protocol: Protocol, connector: NativeConnector) -> NativeSession {
    let p = Profile {
        id: ProfileId::parse("00000000000000000000000000000001").unwrap(),
        revision: 7,
        has_credential: true,
        spec: ProfileSpec {
            label: "local QA".into(),
            engine: EngineId::Native,
            protocol,
            host: addr.ip().to_string(),
            port: addr.port(),
            transport: Transport::Tcp,
            security: if protocol == Protocol::Https {
                Security::Tls
            } else {
                Security::None
            },
        },
    };
    let identity = NativeSessionIdentity {
        id: InstanceId::parse("00000000000000000000000000000002").unwrap(),
        incarnation: InstanceId::parse("00000000000000000000000000000003").unwrap(),
        profile: ProfileBinding::from_profile(&p),
    };
    NativeSession::new_with_connector(
        identity,
        p,
        Some(Credential::new(br#"{"username":"qa","password":"p@ss:word"}"#.to_vec()).unwrap()),
        Arc::new(Semaphore::new(32)),
        connector,
    )
    .unwrap()
}

#[tokio::test]
async fn exact_listener_tls_acceptance_all_native_upstreams() {
    let tls = TlsFixture::new();
    for protocol in [Protocol::Socks5, Protocol::Http, Protocol::Https] {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = target.local_addr().unwrap();
        let tls_target = TlsAcceptor::from(tls.server.clone());
        let target_task = tokio::spawn(async move {
            for status in ["403 Forbidden", "204 No Content"] {
                let (stream, _) = target.accept().await.unwrap();
                let mut stream = tls_target.accept(stream).await.unwrap();
                let request = header(&mut stream).await;
                assert!(request.starts_with("GET / HTTP/1.1\r\n"));
                assert!(request.contains(&format!("Host: target.test:{}\r\n", dest.port())));
                assert!(!request.contains("Proxy-Authorization"));
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = proxy.local_addr().unwrap();
        let tls_proxy = TlsAcceptor::from(tls.server.clone());
        let proxy_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = proxy.accept().await.unwrap();
                if protocol == Protocol::Https {
                    relay(tls_proxy.accept(stream).await.unwrap(), protocol, dest).await;
                } else {
                    relay(stream, protocol, dest).await;
                }
            }
        });
        let connector = NativeConnector::with_qa_root_certificate(tls.ca_der.clone()).unwrap();
        let session = session(upstream, protocol, connector);
        let access = session
            .start_listener(Destination::new("target.test", dest.port()).unwrap(), true)
            .await
            .unwrap();
        assert_eq!(
            session.snapshot().health.phase,
            ListenerHealthPhase::Unchecked
        );
        for status in [403, 204] {
            let report = session.probe_listener(&access, WAIT, true).await.unwrap();
            assert_eq!(report.identity, *session.identity());
            assert_eq!(report.listener_generation, access.generation);
            assert_eq!(report.endpoint, access.endpoint);
            assert_eq!(report.observation.status, status);
            assert!(report.observation.route_verified);
            assert!(!report.route_authorized);
            let health = session.snapshot().health;
            assert_eq!(
                health.phase,
                if status == 204 {
                    ListenerHealthPhase::Passed
                } else {
                    ListenerHealthPhase::Failed
                }
            );
            assert_eq!(health.status, Some(status));
            assert!(health.age_ms.is_some());
            assert_eq!(
                health.error_code,
                if status == 204 {
                    None
                } else {
                    Some("PROBE_HTTP_STATUS_FAILED")
                }
            );
            assert!(!session.snapshot().route_authorized);
        }
        timeout(WAIT, target_task).await.unwrap().unwrap();
        timeout(WAIT, proxy_task).await.unwrap().unwrap();
        // Begin a new observation, verify duplicate refusal and cancellation
        // clears the previous observation rather than restoring old success.
        let guard = session.begin_listener_probe(&access).unwrap();
        assert_eq!(
            session.snapshot().health.phase,
            ListenerHealthPhase::Checking
        );
        assert!(matches!(
            session.begin_listener_probe(&access),
            Err(SupervisorError::NativeProbeBusy)
        ));
        drop(guard);
        assert_eq!(
            session.snapshot().health.phase,
            ListenerHealthPhase::Unchecked
        );
        session.stop();
        let until = Instant::now() + WAIT;
        while !session.drained() {
            assert!(Instant::now() < until);
            sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            session.snapshot().health.phase,
            ListenerHealthPhase::Unchecked
        );
        assert!(matches!(
            session.probe_listener(&access, WAIT, true).await,
            Err(SupervisorError::NativeSessionStopped)
        ));
        println!(
            "Actual scoped listener / {protocol:?} / destination TLS / HTTP 403 then 204 / freshness and stop: PASS"
        );
    }
}
#[tokio::test]
async fn exact_listener_rejects_untrusted_destination_certificate() {
    let tls = TlsFixture::new();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = target.local_addr().unwrap();
    let tls_target = TlsAcceptor::from(tls.server.clone());
    let target_task = tokio::spawn(async move {
        let (stream, _) = target.accept().await.unwrap();
        assert!(tls_target.accept(stream).await.is_err());
    });
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = proxy.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let request = header(&mut stream).await;
        assert!(request.starts_with(&format!("CONNECT target.test:{} HTTP/1.1\r\n", dest.port())));
        let mut target = TcpStream::connect(dest).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
        let _ = copy_bidirectional(&mut stream, &mut target).await;
    });
    // Ordinary production root policy must reject the disposable CA.
    let session = session(addr, Protocol::Http, NativeConnector::new());
    let access = session
        .start_listener(Destination::new("target.test", dest.port()).unwrap(), true)
        .await
        .unwrap();
    assert!(matches!(
        session.probe_listener(&access, WAIT, true).await,
        Err(SupervisorError::NativeProbe(
            roxiproxy_core::providers::errors::ProviderError::TlsVerification
        ))
    ));
    let health = session.snapshot().health;
    assert_eq!(health.phase, ListenerHealthPhase::Failed);
    assert_eq!(health.error_code, Some("TLS_VERIFICATION_FAILED"));
    assert!(!session.snapshot().route_authorized);
    timeout(WAIT, target_task).await.unwrap().unwrap();
    timeout(WAIT, proxy_task).await.unwrap().unwrap();
    session.stop();
}

struct AppRouteFixture {
    _root: tempfile::TempDir,
    paths: roxiproxy_core::paths::AppPaths,
    input: roxiproxy_core::providers::dto::ApplicationPreflightInput,
    profile: Profile,
    desktop: std::path::PathBuf,
    sentinel: std::path::PathBuf,
}
impl AppRouteFixture {
    fn new(upstream: SocketAddr, target_port: u16) -> Self {
        use roxiproxy_core::{
            paths::{AppPaths, XdgEnvironment},
            providers::{
                contracts::ProfileRepository,
                dto::ApplicationPreflightInput,
                models::{
                    ApplicationCompatibility, ApplicationId, ApplicationMode, ApplicationPolicy,
                },
                repositories::SqliteProfiles,
            },
        };
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let paths = AppPaths::from_environment(XdgEnvironment {
            home: Some(home.clone()),
            ..Default::default()
        })
        .unwrap();
        let desktop = home.join(".local/share/applications/roxiproxy-owned-route-qa.desktop");
        let qa_app = home.join(".local/bin/qa-app");
        let sentinel = home.join("unexpected-launch");
        std::fs::create_dir_all(desktop.parent().unwrap()).unwrap();
        std::fs::create_dir_all(qa_app.parent().unwrap()).unwrap();
        std::fs::write(&qa_app, b"\x7fELF\0qa-app").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&qa_app, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(
            &desktop,
            format!(
                "[Desktop Entry]\nType=Application\nName=Owned route QA\nExec={} {}\n",
                qa_app.display(),
                sentinel.display()
            ),
        )
        .unwrap();
        let mut store = SqliteProfiles::open(paths.data_dir()).unwrap();
        let profile = store
            .create(
                &ProfileSpec {
                    label: "Owned QA route".into(),
                    engine: EngineId::Native,
                    protocol: Protocol::Http,
                    host: upstream.ip().to_string(),
                    port: upstream.port(),
                    transport: Transport::Tcp,
                    security: Security::None,
                },
                None,
            )
            .unwrap();
        store.initialize_groups().unwrap();
        store.initialize_subscriptions().unwrap();
        store.initialize_subscription_history().unwrap();
        store.initialize_refresh_policy().unwrap();
        store.initialize_detached_references().unwrap();
        store.initialize_probe_history().unwrap();
        store.initialize_session_probe_history().unwrap();
        store.initialize_applications().unwrap();
        let app = ApplicationId::parse("desktop:roxiproxy-owned-route-qa.desktop").unwrap();
        store
            .add_application(
                &app,
                "desktop",
                Some(desktop.to_str().unwrap()),
                Some(qa_app.to_str().unwrap()),
            )
            .unwrap();
        store
            .set_application_policy(
                &app,
                1,
                &ApplicationPolicy {
                    profile_id: Some(profile.id.clone()),
                    profile_revision: Some(profile.revision),
                    mode: ApplicationMode::ApplicationProxy,
                    compatibility: ApplicationCompatibility::Auto,
                },
            )
            .unwrap();
        let input = ApplicationPreflightInput {
            application_id: app.as_str().into(),
            profile_id: profile.id.as_str().into(),
            profile_revision: profile.revision,
            host: "target.test".into(),
            port: target_port,
            timeout_ms: 5000,
            alternative: false,
        };
        Self {
            _root: root,
            paths,
            input,
            profile,
            desktop,
            sentinel,
        }
    }
    fn review(&self) -> roxiproxy_core::providers::dto::ApplicationPreflightReview {
        roxiproxy_core::providers::actions::preview_application_preflight(&self.paths, &self.input)
            .unwrap()
    }
    fn supervisor(&self) -> crate::engines::actions::Supervisor {
        let runtime = self._root.path().join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        crate::engines::actions::Supervisor::new(
            "/usr/bin/true".into(),
            runtime.join("roxiproxy"),
            self.paths.providers_dir(),
        )
        .unwrap()
    }
}

#[tokio::test]
async fn application_route_real_prepare_rejects_stale_review_and_refusal_revokes() {
    use crate::engines::actions::{
        observe_application_route, open_application_route, prepare_application_route,
    };
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = AppRouteFixture::new(proxy.local_addr().unwrap(), 443);
    let mut supervisor = fixture.supervisor();
    let id = InstanceId::parse(&"a".repeat(32)).unwrap();
    let review = fixture.review();
    let original = std::fs::read(&fixture.desktop).unwrap();
    assert!(matches!(
        prepare_application_route(
            &mut supervisor,
            &fixture.paths,
            id.clone(),
            fixture.input.clone(),
            &review.review_token,
            false
        )
        .await,
        Err(SupervisorError::ConsentRequired)
    ));
    assert!(matches!(
        prepare_application_route(
            &mut supervisor,
            &fixture.paths,
            id.clone(),
            fixture.input.clone(),
            &"f".repeat(64),
            true
        )
        .await,
        Err(SupervisorError::IdentityMismatch)
    ));
    assert!(supervisor.is_empty());
    // Replacing a launcher at the same path invalidates the original review.
    std::fs::write(
        &fixture.desktop,
        [original.as_slice(), b"\n# modified\n"].concat(),
    )
    .unwrap();
    assert!(matches!(
        prepare_application_route(
            &mut supervisor,
            &fixture.paths,
            id.clone(),
            fixture.input.clone(),
            &review.review_token,
            true
        )
        .await,
        Err(SupervisorError::IdentityMismatch)
    ));
    let review = fixture.review();
    let mut route = prepare_application_route(
        &mut supervisor,
        &fixture.paths,
        id.clone(),
        fixture.input.clone(),
        &review.review_token,
        true,
    )
    .await
    .unwrap();
    assert!(route.session.snapshot().application_owned);
    assert!(route.session.snapshot().listener_observed);
    let identity = route.identity();
    let diagnostic = roxiproxy_ipc::dto::ConnectionIdentity {
        instance_id: identity.id.as_str().into(),
        incarnation: identity.incarnation.as_str().into(),
        profile_id: identity.profile.profile_id.as_str().into(),
        revision: identity.profile.revision,
    };
    assert!(matches!(
        crate::engines::actions::exact_session(&supervisor, &diagnostic),
        Err(roxiproxy_ipc::dto::RemoteErrorCode::InstanceNotFound)
    ));

    assert!(matches!(
        open_application_route(&mut route, true).await,
        Err(SupervisorError::NotReady)
    ));
    assert!(matches!(
        observe_application_route(&mut route, false).await,
        Err(SupervisorError::ConsentRequired)
    ));
    assert!(
        timeout(Duration::from_millis(50), proxy.accept())
            .await
            .is_err()
    );
    let refused = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        assert!(
            header(&mut stream)
                .await
                .starts_with("CONNECT target.test:443 HTTP/1.1\r\n")
        );
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .await
            .unwrap();
    });
    assert!(observe_application_route(&mut route, true).await.is_err());
    timeout(WAIT, refused).await.unwrap().unwrap();
    assert!(!route.session.snapshot().listener_observed);
    let until = Instant::now() + WAIT;
    while !supervisor.is_empty() {
        supervisor.tick().await;
        assert!(Instant::now() < until);
        sleep(Duration::from_millis(10)).await;
    }
    assert!(matches!(
        open_application_route(&mut route, true).await,
        Err(SupervisorError::NotReady)
    ));
    // Reusing an instance ID creates a distinct incarnation; dropping the
    // old owner cannot revoke the replacement.
    let old_incarnation = route.identity().incarnation.clone();
    let mut replacement = prepare_application_route(
        &mut supervisor,
        &fixture.paths,
        id,
        fixture.input.clone(),
        &review.review_token,
        true,
    )
    .await
    .unwrap();
    assert_ne!(replacement.identity().incarnation, old_incarnation);
    drop(route);
    assert!(replacement.session.snapshot().listener_observed);
    // A changed application revision is refused before any new probe.
    let mut store =
        roxiproxy_core::providers::repositories::SqliteProfiles::open(fixture.paths.data_dir())
            .unwrap();
    let app =
        roxiproxy_core::providers::models::ApplicationId::parse(&fixture.input.application_id)
            .unwrap();
    store
        .rename_application(&app, 2, "Renamed fixture")
        .unwrap();
    assert!(crate::engines::actions::reconcile_application_route(&mut replacement).is_err());
    assert!(!replacement.session.snapshot().listener_observed);
    assert!(!fixture.sentinel.exists());
}

#[tokio::test]
async fn application_route_exact_listener_tls_observation_then_scoped_tunnel() {
    use crate::engines::{
        actions::{observe_application_route, open_application_route, reconcile_application_route},
        models::ApplicationRoute,
    };
    let tls = TlsFixture::new();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = target.local_addr().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = AppRouteFixture::new(proxy.local_addr().unwrap(), destination.port());
    let review = fixture.review();
    let identity = NativeSessionIdentity {
        id: InstanceId::parse(&"a".repeat(32)).unwrap(),
        incarnation: InstanceId::parse(&"b".repeat(32)).unwrap(),
        profile: ProfileBinding::from_profile(&fixture.profile),
    };
    // Only the test injects the disposable CA; the real preparation path uses
    // public roots. Neither the scope nor TLS identity verification is relaxed.
    let session = NativeSession::new_with_connector(
        identity,
        fixture.profile.clone(),
        None,
        Arc::new(Semaphore::new(32)),
        NativeConnector::with_qa_root_certificate(tls.ca_der.clone()).unwrap(),
    )
    .unwrap();
    let mut route = ApplicationRoute::new(
        fixture.paths.clone(),
        fixture.input.clone(),
        review,
        session,
        Duration::from_secs(60),
    )
    .unwrap();
    route.access = Some(
        route
            .session
            .start_listener(
                Destination::new("target.test", destination.port()).unwrap(),
                true,
            )
            .await
            .unwrap(),
    );
    let acceptor = TlsAcceptor::from(tls.server);
    let target_task = tokio::spawn(async move {
        let (stream, _) = target.accept().await.unwrap();
        let mut tls = acceptor.accept(stream).await.unwrap();
        assert!(header(&mut tls).await.starts_with("GET / HTTP/1.1\r\n"));
        tls.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tls.shutdown().await.unwrap();
        drop(tls);
        // The separately consented scoped transport goes to the same test
        // destination. Echo a marker; never resolve or dial a caller target.
        let (mut stream, _) = target.accept().await.unwrap();
        let mut bytes = [0u8; 5];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"hello");
        stream.write_all(&bytes).await.unwrap();
        assert_eq!(stream.read(&mut bytes).await.unwrap(), 0);
    });
    let proxy_task = tokio::spawn(async move {
        let mut clients = JoinSet::new();
        for _ in 0..2 {
            let (mut stream, _) = proxy.accept().await.unwrap();
            clients.spawn(async move {
                let request = header(&mut stream).await;
                assert!(request.starts_with(&format!(
                    "CONNECT target.test:{} HTTP/1.1\r\n",
                    destination.port()
                )));
                let mut remote = TcpStream::connect(destination).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = copy_bidirectional(&mut stream, &mut remote).await;
            });
        }
        while let Some(done) = clients.join_next().await {
            done.unwrap();
        }
    });
    assert!(matches!(
        open_application_route(&mut route, true).await,
        Err(SupervisorError::NotReady)
    ));
    let observation = observe_application_route(&mut route, true).await.unwrap();
    assert_eq!(observation.observation.status, 204);
    assert_eq!(observation.scope, "owned_destination_scoped_listener");
    assert!(!observation.execution_authorized);
    assert_eq!(
        observation.listener_generation,
        route.current_access().unwrap().generation.as_str()
    );
    assert!(matches!(
        open_application_route(&mut route, false).await,
        Err(SupervisorError::ConsentRequired)
    ));
    let mut stream = open_application_route(&mut route, true).await.unwrap();
    stream.write_all(b"hello").await.unwrap();
    let mut echo = [0u8; 5];
    timeout(WAIT, stream.read_exact(&mut echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo, b"hello");
    assert!(matches!(
        open_application_route(&mut route, true).await,
        Err(SupervisorError::NotReady)
    ));
    // Change the stored application revision while the real relay is open.
    // No caller reconciliation is needed to revoke the live relay.
    {
        let mut store =
            roxiproxy_core::providers::repositories::SqliteProfiles::open(fixture.paths.data_dir())
                .unwrap();
        let app =
            roxiproxy_core::providers::models::ApplicationId::parse(&fixture.input.application_id)
                .unwrap();
        store
            .rename_application(&app, 2, "Changed while connected")
            .unwrap();
    }
    timeout(WAIT, async {
        while route.session.snapshot().listener_observed {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(reconcile_application_route(&mut route).is_err());
    let closed = timeout(WAIT, stream.read(&mut echo)).await.unwrap();
    assert!(closed.is_err() || matches!(closed, Ok(0)));
    timeout(WAIT, target_task).await.unwrap().unwrap();
    timeout(WAIT, proxy_task).await.unwrap().unwrap();
    assert!(!fixture.sentinel.exists());
}

#[tokio::test]
async fn reviewed_transport_bridge_uses_native_engine_and_revokes_on_revision() {
    use crate::engines::{
        actions::{bridge_reviewed_transport, observe_application_route, open_application_route},
        models::ApplicationRoute,
    };
    let tls = TlsFixture::new();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = target.local_addr().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = AppRouteFixture::new(proxy.local_addr().unwrap(), destination.port());
    let review = fixture.review();
    let identity = NativeSessionIdentity {
        id: InstanceId::parse(&"a".repeat(32)).unwrap(),
        incarnation: InstanceId::parse(&"b".repeat(32)).unwrap(),
        profile: ProfileBinding::from_profile(&fixture.profile),
    };
    // Only the test injects the disposable CA; the real preparation path uses
    // public roots. Neither the scope nor TLS identity verification is relaxed.
    let session = NativeSession::new_with_connector(
        identity,
        fixture.profile.clone(),
        None,
        Arc::new(Semaphore::new(32)),
        NativeConnector::with_qa_root_certificate(tls.ca_der.clone()).unwrap(),
    )
    .unwrap();
    let mut route = ApplicationRoute::new(
        fixture.paths.clone(),
        fixture.input.clone(),
        review,
        session,
        Duration::from_secs(60),
    )
    .unwrap();
    route.access = Some(
        route
            .session
            .start_listener(
                Destination::new("target.test", destination.port()).unwrap(),
                true,
            )
            .await
            .unwrap(),
    );
    let acceptor = TlsAcceptor::from(tls.server);
    let target_task = tokio::spawn(async move {
        let (stream, _) = target.accept().await.unwrap();
        let mut tls = acceptor.accept(stream).await.unwrap();
        assert!(header(&mut tls).await.starts_with("GET / HTTP/1.1\r\n"));
        tls.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tls.shutdown().await.unwrap();
        drop(tls);
        // The separately consented scoped transport goes to the same test
        // destination. Echo a marker; never resolve or dial a caller target.
        let (mut stream, _) = target.accept().await.unwrap();
        let mut bytes = [0u8; 5];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"hello");
        stream.write_all(&bytes).await.unwrap();
        assert_eq!(stream.read(&mut bytes).await.unwrap(), 0);
    });
    let proxy_task = tokio::spawn(async move {
        let mut clients = JoinSet::new();
        for _ in 0..2 {
            let (mut stream, _) = proxy.accept().await.unwrap();
            clients.spawn(async move {
                let request = header(&mut stream).await;
                assert!(request.starts_with(&format!(
                    "CONNECT target.test:{} HTTP/1.1\r\n",
                    destination.port()
                )));
                let mut remote = TcpStream::connect(destination).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = copy_bidirectional(&mut stream, &mut remote).await;
            });
        }
        while let Some(done) = clients.join_next().await {
            done.unwrap();
        }
    });
    assert!(matches!(
        open_application_route(&mut route, true).await,
        Err(SupervisorError::NotReady)
    ));
    let observation = observe_application_route(&mut route, true).await.unwrap();
    assert_eq!(observation.observation.status, 204);
    assert_eq!(observation.scope, "owned_destination_scoped_listener");
    assert!(!observation.execution_authorized);
    assert_eq!(
        observation.listener_generation,
        route.current_access().unwrap().generation.as_str()
    );
    assert!(matches!(
        open_application_route(&mut route, false).await,
        Err(SupervisorError::ConsentRequired)
    ));
    let (mut stream, downstream) = tokio::net::UnixStream::pair().unwrap();
    let owned_session = route.session.clone();
    let peer = crate::engines::actions::ExpectedTransportPeer {
        uid: rustix::process::geteuid().as_raw(),
        pid: std::process::id(),
    };
    let bridge = tokio::spawn(bridge_reviewed_transport(route, downstream, peer, true));
    stream.write_all(b"hello").await.unwrap();
    let mut echo = [0u8; 5];
    timeout(WAIT, stream.read_exact(&mut echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo, b"hello");
    // Change the stored application revision while the real relay is open.
    // No caller reconciliation is needed to revoke the live relay.
    {
        let mut store =
            roxiproxy_core::providers::repositories::SqliteProfiles::open(fixture.paths.data_dir())
                .unwrap();
        let app =
            roxiproxy_core::providers::models::ApplicationId::parse(&fixture.input.application_id)
                .unwrap();
        store
            .rename_application(&app, 2, "Changed while connected")
            .unwrap();
    }
    timeout(WAIT, async {
        while owned_session.snapshot().listener_observed {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let closed = timeout(WAIT, stream.read(&mut echo)).await.unwrap();
    assert!(closed.is_err() || matches!(closed, Ok(0)));
    let _ = timeout(WAIT, bridge).await.unwrap().unwrap();
    timeout(WAIT, target_task).await.unwrap().unwrap();
    timeout(WAIT, proxy_task).await.unwrap().unwrap();
    assert!(!fixture.sentinel.exists());
}

#[tokio::test]
async fn application_route_expiry_and_drop_revoke_listener() {
    use crate::engines::models::ApplicationRoute;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = AppRouteFixture::new(proxy.local_addr().unwrap(), 443);
    for drop_early in [false, true] {
        let identity = NativeSessionIdentity {
            id: InstanceId::parse(&"a".repeat(32)).unwrap(),
            incarnation: InstanceId::parse(&"b".repeat(32)).unwrap(),
            profile: ProfileBinding::from_profile(&fixture.profile),
        };
        let session = NativeSession::new(
            identity,
            fixture.profile.clone(),
            None,
            Arc::new(Semaphore::new(32)),
        )
        .unwrap();
        let mut route = ApplicationRoute::new(
            fixture.paths.clone(),
            fixture.input.clone(),
            fixture.review(),
            session.clone(),
            Duration::from_millis(150),
        )
        .unwrap();
        route.access = Some(
            session
                .start_listener(Destination::new("target.test", 443).unwrap(), true)
                .await
                .unwrap(),
        );
        assert!(session.snapshot().listener_observed);
        if drop_early {
            drop(route);
        } else {
            sleep(Duration::from_millis(200)).await;
            assert!(route.current_access().is_err());
            assert!(!session.snapshot().listener_observed);
        }
        let until = Instant::now() + WAIT;
        while !session.drained() {
            assert!(Instant::now() < until);
            sleep(Duration::from_millis(10)).await;
        }
    }
    assert!(
        timeout(Duration::from_millis(50), proxy.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn application_route_watch_revokes_profile_group_and_missing_review() {
    use crate::engines::actions::prepare_application_route;
    use roxiproxy_core::providers::{
        contracts::{CredentialChange, ProfileRepository},
        models::{ApplicationCompatibility, ApplicationId, ApplicationMode, ApplicationPolicy},
        repositories::SqliteProfiles,
    };
    for change in ["profile", "group", "desktop", "supervisor"] {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fixture = AppRouteFixture::new(proxy.local_addr().unwrap(), 443);
        let app = ApplicationId::parse(&fixture.input.application_id).unwrap();
        let group = if change == "group" {
            let mut store = SqliteProfiles::open(fixture.paths.data_dir()).unwrap();
            let group = store.create_application_group("QA group").unwrap();
            store
                .assign_application_group(&app, 2, Some(&group.id))
                .unwrap();
            Some(group.id)
        } else {
            None
        };
        let mut supervisor = Some(fixture.supervisor());
        let route = prepare_application_route(
            supervisor.as_mut().unwrap(),
            &fixture.paths,
            InstanceId::parse(&"a".repeat(32)).unwrap(),
            fixture.input.clone(),
            &fixture.review().review_token,
            true,
        )
        .await
        .unwrap();
        assert!(route.session.snapshot().listener_observed);
        match change {
            "profile" => {
                let mut store = SqliteProfiles::open(fixture.paths.data_dir()).unwrap();
                let mut spec = fixture.profile.spec.clone();
                spec.label = "New profile revision".into();
                store
                    .update(
                        &fixture.profile.id,
                        fixture.profile.revision,
                        &spec,
                        CredentialChange::Keep,
                    )
                    .unwrap();
            }
            "group" => {
                let mut store = SqliteProfiles::open(fixture.paths.data_dir()).unwrap();
                store
                    .set_application_group_policy(
                        &group.unwrap(),
                        2,
                        &ApplicationPolicy {
                            profile_id: None,
                            profile_revision: None,
                            mode: ApplicationMode::Direct,
                            compatibility: ApplicationCompatibility::Auto,
                        },
                    )
                    .unwrap();
            }
            "desktop" => std::fs::remove_file(&fixture.desktop).unwrap(),
            "supervisor" => drop(supervisor.take()),
            _ => unreachable!(),
        }
        timeout(WAIT, async {
            while !route.session.drained() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("failed to revoke {change}"));
        assert!(!route.session.snapshot().listener_observed);
        assert!(route.current_access().is_err());
        assert!(!fixture.sentinel.exists());
        assert!(
            timeout(Duration::from_millis(30), proxy.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn reviewed_transport_bridge_refuses_peer_and_consent_before_proxy_connect() {
    use crate::engines::actions::{
        ExpectedTransportPeer, bridge_reviewed_transport, prepare_application_route,
    };
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = AppRouteFixture::new(proxy.local_addr().unwrap(), 443);
    let mut supervisor = fixture.supervisor();
    let review = fixture.review();
    let peer = ExpectedTransportPeer {
        uid: rustix::process::geteuid().as_raw(),
        pid: std::process::id(),
    };
    for (index, expected, consent) in [
        (0, ExpectedTransportPeer { pid: 0, ..peer }, true),
        (
            1,
            ExpectedTransportPeer {
                uid: peer.uid.wrapping_add(1),
                ..peer
            },
            true,
        ),
        (2, peer, false),
        (3, peer, true),
    ] {
        let id = InstanceId::parse(&format!("{:032x}", index + 1)).unwrap();
        let route = prepare_application_route(
            &mut supervisor,
            &fixture.paths,
            id,
            fixture.input.clone(),
            &review.review_token,
            true,
        )
        .await
        .unwrap();
        let session = route.session.clone();
        let (_client, downstream) = tokio::net::UnixStream::pair().unwrap();
        let result = bridge_reviewed_transport(route, downstream, expected, consent).await;
        match index {
            0 | 1 => assert!(matches!(result, Err(SupervisorError::IdentityMismatch))),
            2 => assert!(matches!(result, Err(SupervisorError::ConsentRequired))),
            _ => assert!(matches!(result, Err(SupervisorError::NotReady))),
        }
        assert_eq!(
            session.snapshot().state,
            super::NativeSessionState::Draining
        );
    }
    assert!(
        timeout(Duration::from_millis(150), proxy.accept())
            .await
            .is_err()
    );
    assert!(!fixture.sentinel.exists());
}

#[tokio::test]
#[ignore = "requires explicit owned-bridge QA binary and unprivileged user namespaces"]
async fn owned_namespace_bridge_real_native_transport_revocation() {
    for mode in ["revision", "supervisor", "cancel"] {
        owned_namespace_session_case(mode, false).await;
    }
}

#[tokio::test]
#[ignore = "requires provisioned bridge QA binary, mapped namespaces and delegated cgroup v2"]
async fn provisioned_namespace_bridge_selected_provider_revocation() {
    for mode in ["revision", "supervisor", "cancel", "scope"] {
        owned_namespace_session_case(mode, true).await;
    }
}

async fn owned_namespace_session_case(mode: &str, provisioned: bool) {
    use crate::engines::{
        actions::{observe_application_route, open_application_route},
        models::{ApplicationRoute, OwnedTransportSession},
    };
    use std::process::Stdio;
    // Run daemon as the ordinary user, not root. Only the fixed launcher
    // enters a mapped user/net namespace. The daemon's private store policy
    // is unchanged. This path is explicit QA-only, not a production option.
    let binary = std::env::var("ROXI_QA_OWNED_BRIDGE_BIN").expect("QA fixture binary");
    use std::os::unix::fs::PermissionsExt;
    let provision_state = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        provision_state.path(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let mut launch = tokio::process::Command::new("/usr/bin/unshare");
    launch.args(["-Urn", &binary]);
    if provisioned {
        launch
            .arg("--provisioned-bridge")
            .arg(provision_state.path());
    }
    let owned = launch
        .env(
            "ROXI_QA_PARENT_NET",
            std::fs::read_link("/proc/self/ns/net").unwrap(),
        )
        .env(
            "ROXI_QA_PARENT_USER",
            std::fs::read_link("/proc/self/ns/user").unwrap(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let supervisor_pid = owned.id().unwrap();
    let owner = if provisioned {
        OwnedTransportSession::new_provisioned_fixture(owned)
    } else {
        OwnedTransportSession::new(owned)
    };
    let tls = TlsFixture::new();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = target.local_addr().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = AppRouteFixture::new(proxy.local_addr().unwrap(), destination.port());
    let review = fixture.review();
    let identity = NativeSessionIdentity {
        id: InstanceId::parse(&"a".repeat(32)).unwrap(),
        incarnation: InstanceId::parse(&"b".repeat(32)).unwrap(),
        profile: ProfileBinding::from_profile(&fixture.profile),
    };
    // Only the test injects the disposable CA; the real preparation path uses
    // public roots. Neither the scope nor TLS identity verification is relaxed.
    let session = NativeSession::new_with_connector(
        identity,
        fixture.profile.clone(),
        None,
        Arc::new(Semaphore::new(32)),
        NativeConnector::with_qa_root_certificate(tls.ca_der.clone()).unwrap(),
    )
    .unwrap();
    let mut route = ApplicationRoute::new(
        fixture.paths.clone(),
        fixture.input.clone(),
        review,
        session,
        Duration::from_secs(60),
    )
    .unwrap();
    route.access = Some(
        route
            .session
            .start_listener(
                Destination::new("target.test", destination.port()).unwrap(),
                true,
            )
            .await
            .unwrap(),
    );
    let acceptor = TlsAcceptor::from(tls.server);
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    let target_task = tokio::spawn(async move {
        let (stream, _) = target.accept().await.unwrap();
        let mut tls = acceptor.accept(stream).await.unwrap();
        assert!(header(&mut tls).await.starts_with("GET / HTTP/1.1\r\n"));
        tls.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tls.shutdown().await.unwrap();
        drop(tls);
        // The separately consented scoped transport goes to the same test
        // destination. Echo a marker; never resolve or dial a caller target.
        let (mut stream, _) = target.accept().await.unwrap();
        let mut bytes = [0u8; 5];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"hello");
        stream.write_all(&bytes).await.unwrap();
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ack!!");
        ack_tx.send(()).unwrap();
        assert_eq!(stream.read(&mut bytes).await.unwrap(), 0);
    });
    let proxy_task = tokio::spawn(async move {
        let mut clients = JoinSet::new();
        for _ in 0..2 {
            let (mut stream, _) = proxy.accept().await.unwrap();
            clients.spawn(async move {
                let request = header(&mut stream).await;
                assert!(request.starts_with(&format!(
                    "CONNECT target.test:{} HTTP/1.1\r\n",
                    destination.port()
                )));
                let mut remote = TcpStream::connect(destination).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = copy_bidirectional(&mut stream, &mut remote).await;
            });
        }
        while let Some(done) = clients.join_next().await {
            done.unwrap();
        }
    });
    assert!(matches!(
        open_application_route(&mut route, true).await,
        Err(SupervisorError::NotReady)
    ));
    let observation = observe_application_route(&mut route, true).await.unwrap();
    assert_eq!(observation.observation.status, 204);
    assert_eq!(observation.scope, "owned_destination_scoped_listener");
    assert!(!observation.execution_authorized);
    assert_eq!(
        observation.listener_generation,
        route.current_access().unwrap().generation.as_str()
    );
    assert!(matches!(
        open_application_route(&mut route, false).await,
        Err(SupervisorError::ConsentRequired)
    ));
    let owned_session = route.session.clone();
    let mut bridge = tokio::spawn(owner.run(route, true));
    tokio::select! {
        result = &mut bridge => panic!("bridge exited before ACK: {result:?}"),
        result = timeout(WAIT, ack_rx) => {result.unwrap().unwrap();}
    }
    // The actual child/wrapper identities are observed independently.
    fn child_of(pid: u32) -> u32 {
        let raw = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap();
        let ids: Vec<_> = raw.split_whitespace().collect();
        assert_eq!(ids.len(), 1);
        ids[0].parse().unwrap()
    }
    let wrapper = if provisioned {
        let raw = std::fs::read_to_string(format!(
            "/proc/{supervisor_pid}/task/{supervisor_pid}/children"
        ))
        .unwrap();
        let children: Vec<u32> = raw
            .split_whitespace()
            .map(|pid| pid.parse().unwrap())
            .collect();
        assert_eq!(children.len(), 2);
        // Keeper is a fixed sleep; only the wrapper has a PID namespace init.
        *children
            .iter()
            .find(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
                    .is_ok_and(|v| !v.trim().is_empty())
            })
            .unwrap()
    } else {
        child_of(supervisor_pid)
    };
    let init = child_of(wrapper);
    let descendant = child_of(init);
    let ledger_path = provision_state
        .path()
        .join("provisioning")
        .join(format!("{supervisor_pid}-1.json"));
    if provisioned {
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&ledger_path).unwrap()).unwrap();
        assert_eq!(record["record"]["phase"], "bridge_ready");
    }
    match mode {
        "revision" => {
            let mut store = roxiproxy_core::providers::repositories::SqliteProfiles::open(
                fixture.paths.data_dir(),
            )
            .unwrap();
            let app = roxiproxy_core::providers::models::ApplicationId::parse(
                &fixture.input.application_id,
            )
            .unwrap();
            store
                .rename_application(&app, 2, "Changed while connected")
                .unwrap();
        }
        "supervisor" => {
            rustix::process::kill_process(
                rustix::process::Pid::from_raw(supervisor_pid as i32).unwrap(),
                rustix::process::Signal::KILL,
            )
            .unwrap();
        }
        "cancel" => bridge.abort(),
        "scope" if provisioned => {
            // A live process leaving the attested scope invalidates the
            // transport even when its executable/netns/PID are unchanged.
            let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap();
            let parent = std::path::Path::new("/sys/fs/cgroup")
                .join(cgroup.trim().strip_prefix("0::/").unwrap());
            std::fs::write(parent.join("cgroup.procs"), init.to_string()).unwrap();
        }
        _ => unreachable!(),
    }
    let finished = timeout(WAIT, bridge).await.unwrap();
    if mode == "cancel" {
        assert!(finished.unwrap_err().is_cancelled());
    } else if mode == "scope" {
        assert!(matches!(
            finished.unwrap(),
            Err(SupervisorError::IdentityMismatch)
        ));
    } else {
        let _ = finished.unwrap();
    }
    timeout(WAIT, async {
        loop {
            let dead = |pid: u32| match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(raw) => raw
                    .rsplit_once(')')
                    .unwrap()
                    .1
                    .split_whitespace()
                    .next()
                    .is_some_and(|s| s == "Z" || s == "X"),
                Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            };
            if [supervisor_pid, wrapper, init, descendant]
                .into_iter()
                .all(dead)
                && !owned_session.snapshot().listener_observed
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    eprintln!("PASS: owned transport {mode}, upstream and process tree closed");
    timeout(WAIT, target_task).await.unwrap().unwrap();
    timeout(WAIT, proxy_task).await.unwrap().unwrap();
    assert!(!fixture.sentinel.exists());
    if provisioned {
        let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let scope = std::path::Path::new("/sys/fs/cgroup")
            .join(cgroup.trim().strip_prefix("0::/").unwrap())
            .join(format!("roxiproxy-{supervisor_pid}-1.scope"));
        let deadline = tokio::time::Instant::now() + WAIT;
        while scope.exists()
            && !std::fs::read_to_string(scope.join("cgroup.events"))
                .is_ok_and(|v| v.lines().any(|l| l == "populated 0"))
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "scope still populated"
            );
            sleep(Duration::from_millis(10)).await;
        }
        let recovered = tokio::process::Command::new("/usr/bin/unshare")
            .args(["-Urn", &binary, "--recover-provisioned-bridge"])
            .arg(provision_state.path())
            .arg(supervisor_pid.to_string())
            .env(
                "ROXI_QA_PARENT_NET",
                std::fs::read_link("/proc/self/ns/net").unwrap(),
            )
            .env(
                "ROXI_QA_PARENT_USER",
                std::fs::read_link("/proc/self/ns/user").unwrap(),
            )
            .status()
            .await
            .unwrap();
        assert!(recovered.success());
        assert!(!scope.exists());
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&ledger_path).unwrap()).unwrap();
        assert_eq!(record["record"]["phase"], "released");
        eprintln!("PASS: provisioned scope recovered after {mode}");
    }
}

#[tokio::test]
async fn reviewed_executable_pin_requires_consent_and_current_review() {
    use roxiproxy_core::providers::actions::pin_reviewed_executable;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = AppRouteFixture::new(proxy.local_addr().unwrap(), 443);
    let review = fixture.review();
    assert!(pin_reviewed_executable(&fixture.paths, &fixture.input, &review, false).is_err());
    let pinned = pin_reviewed_executable(&fixture.paths, &fixture.input, &review, true).unwrap();
    pinned.verify().unwrap();
    // The reviewed desktop app is touch, not the running test process.
    assert!(pinned.matches_process_image(std::process::id()).is_err());
    let mut raw = std::fs::read(&fixture.desktop).unwrap();
    raw.extend_from_slice(b"\n# stale launch review\n");
    std::fs::write(&fixture.desktop, raw).unwrap();
    assert!(pin_reviewed_executable(&fixture.paths, &fixture.input, &review, true).is_err());
    assert!(!fixture.sentinel.exists());
    assert!(
        timeout(Duration::from_millis(50), proxy.accept())
            .await
            .is_err()
    );
}
