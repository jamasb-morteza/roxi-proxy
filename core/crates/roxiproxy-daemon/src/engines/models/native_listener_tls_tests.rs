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
