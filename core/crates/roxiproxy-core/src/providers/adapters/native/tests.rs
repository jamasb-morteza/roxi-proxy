use super::NativeConnector;
use crate::providers::{
    contracts::TunnelConnector,
    errors::ProviderError,
    models::{
        Credential, Destination, EngineId, Profile, ProfileId, ProfileSpec, Protocol, Security,
        Transport,
    },
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
const WAIT: Duration = Duration::from_secs(5);

fn profile(addr: SocketAddr, protocol: Protocol, auth: bool) -> Profile {
    Profile {
        id: ProfileId::parse("00000000000000000000000000000001").unwrap(),
        revision: 1,
        has_credential: auth,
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
    }
}
fn auth() -> Credential {
    Credential::new(br#"{"username":"qa","password":"p@ss:word"}"#.to_vec()).unwrap()
}
async fn listen() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}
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
    client: Arc<ClientConfig>,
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
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                std::fs::read(dir.join("ca.der")).unwrap(),
            ))
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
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
            client: Arc::new(client),
            server: Arc::new(server),
        }
    }
}

#[tokio::test]
async fn authenticated_socks_http_and_https_relay_real_destination_tls() {
    let tls = TlsFixture::new();
    let connector = NativeConnector::with_tls(tls.client.clone());
    for protocol in [Protocol::Socks5, Protocol::Http, Protocol::Https] {
        let target = listen().await;
        let dest = target.local_addr().unwrap();
        let target_accept = TlsAcceptor::from(tls.server.clone());
        let target_task = tokio::spawn(async move {
            let (stream, _) = target.accept().await.unwrap();
            let mut stream = target_accept.accept(stream).await.unwrap();
            let req = header(&mut stream).await;
            assert!(req.starts_with("GET / HTTP/1.1\r\n"));
            assert!(req.contains(&format!("Host: target.test:{}\r\n", dest.port())));
            assert!(!req.contains("Proxy-Authorization"));
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        let proxy = listen().await;
        let p = profile(proxy.local_addr().unwrap(), protocol, true);
        let proxy_accept = TlsAcceptor::from(tls.server.clone());
        let proxy_task = tokio::spawn(async move {
            let (stream, _) = proxy.accept().await.unwrap();
            if protocol == Protocol::Https {
                relay(proxy_accept.accept(stream).await.unwrap(), protocol, dest).await;
            } else {
                relay(stream, protocol, dest).await;
            }
        });
        let status = connector
            .https_status(
                &p,
                Some(&auth()),
                &Destination::new("target.test", dest.port()).unwrap(),
                WAIT,
            )
            .await
            .unwrap();
        assert_eq!(status, 204);
        timeout(WAIT, target_task).await.unwrap().unwrap();
        timeout(WAIT, proxy_task).await.unwrap().unwrap();
        println!(
            "Actual loopback {:?} authenticated tunnel + verified destination TLS + HTTP 204 PASS",
            protocol
        );
    }
}
#[tokio::test]
async fn socks_auth_downgrade_and_rejection_fail_closed() {
    let proxy = listen().await;
    let p = profile(proxy.local_addr().unwrap(), Protocol::Socks5, true);
    let task = tokio::spawn(async move {
        let (mut s, _) = proxy.accept().await.unwrap();
        let mut greeting = [0; 3];
        s.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 2]);
        s.write_all(&[5, 0]).await.unwrap();
        let mut b = [0];
        assert_eq!(s.read(&mut b).await.unwrap(), 0);
    });
    let r = NativeConnector::new()
        .open_tunnel(
            &p,
            Some(&auth()),
            &Destination::new("target.test", 443).unwrap(),
            WAIT,
        )
        .await;
    assert!(matches!(r, Err(ProviderError::ProxyAuthentication)));
    timeout(WAIT, task).await.unwrap().unwrap();
}
#[tokio::test]
async fn http_rejection_never_dials_destination_directly() {
    let destination = listen().await;
    let addr = destination.local_addr().unwrap();
    let proxy = listen().await;
    let p = profile(proxy.local_addr().unwrap(), Protocol::Http, false);
    let task = tokio::spawn(async move {
        let (mut s, _) = proxy.accept().await.unwrap();
        let req = header(&mut s).await;
        assert!(req.starts_with(&format!("CONNECT {} HTTP/1.1", addr)));
        s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .unwrap();
    });
    let r = NativeConnector::new()
        .open_tunnel(
            &p,
            None,
            &Destination::new("127.0.0.1", addr.port()).unwrap(),
            WAIT,
        )
        .await;
    assert!(matches!(r, Err(ProviderError::ProxyAuthentication)));
    task.await.unwrap();
    assert!(
        timeout(Duration::from_millis(150), destination.accept())
            .await
            .is_err()
    );
}
#[tokio::test]
async fn socks_ipv4_ipv6_and_domain_wire_forms_and_no_auth() {
    for (host, expected) in [
        ("127.0.0.2", vec![1, 127, 0, 0, 2]),
        ("::1", {
            let mut v = vec![4];
            v.extend(std::net::Ipv6Addr::LOCALHOST.octets());
            v
        }),
        ("target.test", b"\x03\x0btarget.test".to_vec()),
    ] {
        let proxy = listen().await;
        let p = profile(proxy.local_addr().unwrap(), Protocol::Socks5, false);
        let task = tokio::spawn(async move {
            let (mut s, _) = proxy.accept().await.unwrap();
            let mut greeting = [0; 3];
            s.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();
            let mut request = vec![0; 3 + expected.len() + 2];
            s.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..3], &[5, 1, 0]);
            assert_eq!(&request[3..3 + expected.len()], expected.as_slice());
            assert_eq!(&request[request.len() - 2..], &443u16.to_be_bytes());
            s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let r = NativeConnector::new()
            .open_tunnel(&p, None, &Destination::new(host, 443).unwrap(), WAIT)
            .await;
        assert!(matches!(r, Err(ProviderError::ProxyRejected)));
        task.await.unwrap();
    }
}
#[tokio::test]
async fn untrusted_proxy_tls_fails_before_credentials() {
    let tls = TlsFixture::new();
    let proxy = listen().await;
    let p = profile(proxy.local_addr().unwrap(), Protocol::Https, true);
    let task = tokio::spawn(async move {
        let (s, _) = proxy.accept().await.unwrap();
        assert!(TlsAcceptor::from(tls.server).accept(s).await.is_err());
    });
    let r = NativeConnector::new()
        .open_tunnel(
            &p,
            Some(&auth()),
            &Destination::new("target.test", 443).unwrap(),
            WAIT,
        )
        .await;
    assert!(matches!(r, Err(ProviderError::TlsVerification)));
    timeout(WAIT, task).await.unwrap().unwrap();
}
#[tokio::test]
async fn stalled_and_oversized_proxy_responses_are_bounded() {
    for oversized in [false, true] {
        let proxy = listen().await;
        let p = profile(proxy.local_addr().unwrap(), Protocol::Http, false);
        let task = tokio::spawn(async move {
            let (mut s, _) = proxy.accept().await.unwrap();
            header(&mut s).await;
            if oversized {
                let _ = s.write_all(&vec![b'A'; 8193]).await;
            } else {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let r = NativeConnector::new()
            .open_tunnel(
                &p,
                None,
                &Destination::new("target.test", 443).unwrap(),
                Duration::from_millis(250),
            )
            .await;
        assert!(if oversized {
            matches!(r, Err(ProviderError::ProxyResponse))
        } else {
            matches!(r, Err(ProviderError::RouteTimeout))
        });
        task.abort();
        let _ = task.await;
    }
}
#[test]
fn destination_and_credentials_are_validated_without_network() {
    for host in [
        "",
        "bad\r\nHost: evil",
        "a/b",
        "a:443",
        "[::1]",
        "-foo.test",
    ] {
        assert!(Destination::new(host, 443).is_err());
    }
    assert_eq!(
        Destination::new("::1", 443).unwrap().authority(),
        "[::1]:443"
    );
    let p = profile("127.0.0.1:1234".parse().unwrap(), Protocol::Http, true);
    assert!(NativeConnector::validate(&p, None).is_err());
    let wrong =
        Credential::new(br#"{"username":"user:bad","password":"secret"}"#.to_vec()).unwrap();
    assert!(NativeConnector::validate(&p, Some(&wrong)).is_err());
    let escaped = Credential::new(br#"{"username":"user","password":"quote\""}"#.to_vec()).unwrap();
    assert!(NativeConnector::validate(&p, Some(&escaped)).is_ok());
}

#[tokio::test]
async fn destination_certificate_name_mismatch_is_not_success() {
    let tls = TlsFixture::new();
    let target = listen().await;
    let addr = target.local_addr().unwrap();
    let server = TlsAcceptor::from(tls.server.clone());
    let target_task = tokio::spawn(async move {
        let (s, _) = target.accept().await.unwrap();
        assert!(server.accept(s).await.is_err());
    });
    let proxy = listen().await;
    let p = profile(proxy.local_addr().unwrap(), Protocol::Http, false);
    let proxy_task = tokio::spawn(async move {
        let (mut s, _) = proxy.accept().await.unwrap();
        let req = header(&mut s).await;
        assert!(req.starts_with(&format!("CONNECT wrong.test:{} HTTP/1.1", addr.port())));
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let mut target = TcpStream::connect(addr).await.unwrap();
        let _ = copy_bidirectional(&mut s, &mut target).await;
    });
    let connector = NativeConnector::with_tls(tls.client.clone());
    let result = connector
        .https_status(
            &p,
            None,
            &Destination::new("wrong.test", addr.port()).unwrap(),
            WAIT,
        )
        .await;
    assert!(matches!(result, Err(ProviderError::TlsVerification)));
    timeout(WAIT, target_task).await.unwrap().unwrap();
    timeout(WAIT, proxy_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn malformed_http_header_is_rejected_without_using_tunnel() {
    let proxy = listen().await;
    let p = profile(proxy.local_addr().unwrap(), Protocol::Http, false);
    let task = tokio::spawn(async move {
        let (mut s, _) = proxy.accept().await.unwrap();
        header(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\n invalid field\r\n\r\n")
            .await
            .unwrap();
    });
    assert!(matches!(
        NativeConnector::new()
            .open_tunnel(
                &p,
                None,
                &Destination::new("target.test", 443).unwrap(),
                WAIT
            )
            .await,
        Err(ProviderError::ProxyResponse)
    ));
    task.await.unwrap();
}
