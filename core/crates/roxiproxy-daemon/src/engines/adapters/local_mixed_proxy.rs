//! Owner-only loopback mixed proxy (`HTTP CONNECT` + `SOCKS5`) adapter.
//! Forwards exclusively through a saved `NativeConnector` profile or a
//! daemon-owned loopback `SOCKS5` instance (`openssh`/`xray`). Zero direct
//! fallback, zero credentials exposed on loopback, bounded concurrency.
use roxiproxy_core::providers::{
    adapters::native::NativeConnector,
    contracts::{Tunnel, TunnelConnector},
    errors::ProviderError,
    models::{
        Credential, Destination, EngineId, Profile, ProfileId, ProfileSpec, Protocol, Security,
        Transport,
    },
};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinHandle,
    time::timeout,
};

const MAX_CONCURRENT_CLIENTS: usize = 128;
const MAX_HTTP_HEADER_BYTES: usize = 8192;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Clone)]
pub(crate) enum MixedUpstream {
    Native {
        profile: Arc<Profile>,
        credential: Option<Arc<Credential>>,
        connector: Arc<NativeConnector>,
    },
    LoopbackSocks5 {
        profile: Arc<Profile>,
        connector: Arc<NativeConnector>,
    },
}

impl MixedUpstream {
    pub(crate) fn native(profile: Profile, credential: Option<Credential>) -> Self {
        Self::Native {
            profile: Arc::new(profile),
            credential: credential.map(Arc::new),
            connector: Arc::new(NativeConnector::new()),
        }
    }

    pub(crate) fn loopback_socks5(upstream: SocketAddr) -> Result<Self, ProviderError> {
        if !upstream.ip().is_loopback() || upstream.port() == 0 {
            return Err(ProviderError::InvalidField("upstream"));
        }
        let spec = ProfileSpec {
            label: "loopback-upstream".to_owned(),
            engine: EngineId::Native,
            protocol: Protocol::Socks5,
            host: upstream.ip().to_string(),
            port: upstream.port(),
            transport: Transport::Tcp,
            security: Security::None,
        };
        spec.validate()?;
        let profile = Profile {
            id: ProfileId::parse("00000000000000000000000000000001")?,
            revision: 1,
            spec,
            has_credential: false,
        };
        Ok(Self::LoopbackSocks5 {
            profile: Arc::new(profile),
            connector: Arc::new(NativeConnector::new()),
        })
    }

    async fn open(&self, dest: &Destination) -> Result<Tunnel, ProviderError> {
        match self {
            Self::Native {
                profile,
                credential,
                connector,
            } => {
                connector
                    .open_tunnel(profile, credential.as_deref(), dest, UPSTREAM_TIMEOUT)
                    .await
            }
            Self::LoopbackSocks5 { profile, connector } => {
                connector
                    .open_tunnel(profile, None, dest, UPSTREAM_TIMEOUT)
                    .await
            }
        }
    }
}

pub(crate) struct LocalMixedProxy {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

pub(crate) struct MixedEndpointEntry {
    pub(crate) incarnation: crate::engines::models::InstanceId,
    pub(crate) profile_id: ProfileId,
    pub(crate) revision: u64,
    pub(crate) engine: EngineId,
    pub(crate) protocol: Protocol,
    pub(crate) upstream_instance: Option<crate::engines::models::InstanceId>,
    pub(crate) upstream_port: Option<u16>,
    pub(crate) proxy: LocalMixedProxy,
}

impl LocalMixedProxy {
    pub(crate) async fn bind(upstream: MixedUpstream) -> std::io::Result<Self> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let addr = listener.local_addr()?;
        let budget = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    break;
                };
                if !peer.ip().is_loopback() {
                    continue;
                }
                let Ok(permit) = budget.clone().try_acquire_owned() else {
                    continue;
                };
                let up = upstream.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_client(stream, up).await;
                });
            }
        });
        Ok(Self { addr, task })
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for LocalMixedProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_client(mut client: TcpStream, upstream: MixedUpstream) -> std::io::Result<()> {
    let mut first = [0u8; 1];
    match timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut first)).await {
        Ok(Ok(_)) => {}
        _ => return Ok(()),
    }
    if first[0] == 0x05 {
        handle_socks5(client, upstream).await
    } else {
        handle_http_connect(client, first[0], upstream).await
    }
}

async fn handle_socks5(mut client: TcpStream, upstream: MixedUpstream) -> std::io::Result<()> {
    let dest = match timeout(HANDSHAKE_TIMEOUT, negotiate_socks5_request(&mut client)).await {
        Ok(Ok(Some(dest))) => dest,
        _ => return Ok(()),
    };
    let mut tunnel = match upstream.open(&dest).await {
        Ok(tunnel) => tunnel,
        Err(_) => {
            let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            let _ = client.shutdown().await;
            return Ok(());
        }
    };
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut tunnel).await;
    Ok(())
}

async fn negotiate_socks5_request(client: &mut TcpStream) -> std::io::Result<Option<Destination>> {
    let nmethods = client.read_u8().await? as usize;
    if nmethods == 0 {
        return Ok(None);
    }
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[5, 0xFF]).await;
        return Ok(None);
    }
    client.write_all(&[5, 0]).await?;

    let mut hdr = [0u8; 4];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 5 || hdr[2] != 0 {
        return Ok(None);
    }
    if hdr[1] != 1 {
        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Ok(None);
    }
    let host = match hdr[3] {
        1 => {
            let mut octets = [0u8; 4];
            client.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        3 => {
            let len = client.read_u8().await? as usize;
            if len == 0 {
                let _ = client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return Ok(None);
            }
            let mut buf = vec![0u8; len];
            client.read_exact(&mut buf).await?;
            match String::from_utf8(buf) {
                Ok(domain) => domain,
                Err(_) => {
                    let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return Ok(None);
                }
            }
        }
        4 => {
            let mut octets = [0u8; 16];
            client.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        }
        _ => {
            let _ = client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Ok(None);
        }
    };
    let port = client.read_u16().await?;
    match Destination::new(&host, port) {
        Ok(dest) => Ok(Some(dest)),
        Err(_) => {
            let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            Ok(None)
        }
    }
}

fn parse_connect_authority(target: &str) -> Option<Destination> {
    let (host, port_str) = if let Some(rest) = target.strip_prefix('[') {
        let (addr, after) = rest.split_once("]:")?;
        if addr.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        (addr, after)
    } else {
        target.rsplit_once(':')?
    };
    let port: u16 = port_str.parse().ok()?;
    Destination::new(host, port).ok()
}

async fn handle_http_connect(
    mut client: TcpStream,
    first_byte: u8,
    upstream: MixedUpstream,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(512);
    buf.push(first_byte);
    let mut chunk = [0u8; 1024];
    let header_end = timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Some(pos + 4);
            }
            if buf.len() >= MAX_HTTP_HEADER_BYTES {
                return None;
            }
            match client.read(&mut chunk).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => {
                    let take = n.min(MAX_HTTP_HEADER_BYTES - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
        }
    })
    .await
    .ok()
    .flatten();
    let Some(end) = header_end else {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    };
    let head = match std::str::from_utf8(&buf[..end]) {
        Ok(s) => s,
        Err(_) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
    };
    let mut parts = head
        .lines()
        .next()
        .unwrap_or_default()
        .split_ascii_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    if method != "CONNECT" {
        let _ = client
            .write_all(
                b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    let Some(dest) = parse_connect_authority(target) else {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    };
    let mut tunnel = match upstream.open(&dest).await {
        Ok(tunnel) => tunnel,
        Err(_) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = client.shutdown().await;
            return Ok(());
        }
    };
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    if end < buf.len() {
        tunnel.write_all(&buf[end..]).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut tunnel).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn mock_socks5_echo_upstream() -> (SocketAddr, JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 4];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [5, 1, 0, 3]);
            let dlen = s.read_u8().await.unwrap() as usize;
            let mut host = vec![0u8; dlen];
            s.read_exact(&mut host).await.unwrap();
            let port = s.read_u16().await.unwrap();
            assert_eq!(port, 443);
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            let mut payload = [0u8; 5];
            s.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"hello");
            s.write_all(b"world").await.unwrap();
            host
        });
        (addr, task)
    }

    #[tokio::test]
    async fn mixed_proxy_forwards_http_connect_with_remote_hostname() {
        let (up_addr, up_task) = mock_socks5_echo_upstream().await;
        let proxy = LocalMixedProxy::bind(MixedUpstream::loopback_socks5(up_addr).unwrap())
            .await
            .unwrap();
        let mut client = TcpStream::connect(proxy.addr()).await.unwrap();
        client
            .write_all(b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = [0u8; 39];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        client.write_all(b"hello").await.unwrap();
        let mut echo = [0u8; 5];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"world");
        assert_eq!(up_task.await.unwrap(), b"chatgpt.com");
    }

    #[tokio::test]
    async fn mixed_proxy_forwards_socks5_with_remote_hostname() {
        let (up_addr, up_task) = mock_socks5_echo_upstream().await;
        let proxy = LocalMixedProxy::bind(MixedUpstream::loopback_socks5(up_addr).unwrap())
            .await
            .unwrap();
        let mut client = TcpStream::connect(proxy.addr()).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        client.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [5, 0]);
        let host = b"api.openai.com";
        let mut req = vec![5, 1, 0, 3, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep[..2], &[5, 0]);
        client.write_all(b"hello").await.unwrap();
        let mut echo = [0u8; 5];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"world");
        assert_eq!(up_task.await.unwrap(), host);
    }

    #[tokio::test]
    async fn mixed_proxy_refuses_non_connect_and_dead_upstream_without_direct_fallback() {
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let proxy = LocalMixedProxy::bind(MixedUpstream::loopback_socks5(dead_addr).unwrap())
            .await
            .unwrap();

        let mut c1 = TcpStream::connect(proxy.addr()).await.unwrap();
        c1.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = vec![0u8; 64];
        let n1 = c1.read(&mut r1).await.unwrap();
        assert!(
            std::str::from_utf8(&r1[..n1])
                .unwrap()
                .starts_with("HTTP/1.1 501")
        );

        let mut c2 = TcpStream::connect(proxy.addr()).await.unwrap();
        c2.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = vec![0u8; 64];
        let n2 = c2.read(&mut r2).await.unwrap();
        assert!(
            std::str::from_utf8(&r2[..n2])
                .unwrap()
                .starts_with("HTTP/1.1 502")
        );
    }
}
