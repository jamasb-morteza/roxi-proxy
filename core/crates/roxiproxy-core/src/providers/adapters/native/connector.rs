use super::{credentials, http_connect, socks5, tls};
use crate::providers::{
    contracts::{Tunnel, TunnelConnector},
    errors::ProviderError,
    models::{Credential, Destination, EngineId, Profile, Protocol},
};
use rustls::ClientConfig;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};

pub struct NativeConnector {
    tls: Arc<ClientConfig>,
}
impl Default for NativeConnector {
    fn default() -> Self {
        Self {
            tls: tls::public_roots(),
        }
    }
}
impl NativeConnector {
    pub fn new() -> Self {
        Self::default()
    }
    #[cfg(test)]
    pub(super) fn with_tls(tls: Arc<ClientConfig>) -> Self {
        Self { tls }
    }
    /// QA-only explicit CA injection; retains normal TLS chain and hostname
    /// verification. No environment, profile or IPC trust override.
    #[cfg(feature = "qa-fixtures")]
    pub fn with_qa_root_certificate(der: Vec<u8>) -> Result<Self, ProviderError> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(der))
            .map_err(|_| ProviderError::TlsVerification)?;
        let tls =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| ProviderError::TlsVerification)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Self { tls: Arc::new(tls) })
    }
    pub fn validate(
        profile: &Profile,
        credential: Option<&Credential>,
    ) -> Result<(), ProviderError> {
        profile.spec.validate()?;
        if profile.spec.engine != EngineId::Native
            || !matches!(
                profile.spec.protocol,
                Protocol::Socks5 | Protocol::Http | Protocol::Https
            )
        {
            return Err(ProviderError::UnsupportedProvider);
        }
        if profile.has_credential != credential.is_some() {
            return Err(ProviderError::Credential);
        }
        let auth = credentials::parse(credential)?;
        if matches!(profile.spec.protocol, Protocol::Http | Protocol::Https)
            && auth.as_ref().is_some_and(|p| p.username.contains(':'))
        {
            return Err(ProviderError::InvalidField("proxy_credential"));
        }
        Ok(())
    }
}
impl TunnelConnector for NativeConnector {
    async fn open_tunnel(
        &self,
        profile: &Profile,
        credential: Option<&Credential>,
        dest: &Destination,
        deadline: Duration,
    ) -> Result<Tunnel, ProviderError> {
        Self::validate(profile, credential)?;
        if deadline < Duration::from_millis(100) || deadline > Duration::from_secs(30) {
            return Err(ProviderError::InvalidField("timeout"));
        }
        let auth = credentials::parse(credential)?;
        timeout(deadline, async {
            // The ONLY TCP connect in this adapter is to the configured proxy.
            let mut stream = TcpStream::connect((profile.spec.host.as_str(), profile.spec.port))
                .await
                .map_err(|_| ProviderError::ProxyConnect)?;
            match profile.spec.protocol {
                Protocol::Socks5 => {
                    socks5::negotiate(&mut stream, dest, auth.as_ref()).await?;
                    Ok(Box::new(stream) as Tunnel)
                }
                Protocol::Http => {
                    http_connect::negotiate(&mut stream, dest, auth.as_ref()).await?;
                    Ok(Box::new(stream) as Tunnel)
                }
                Protocol::Https => {
                    let mut stream =
                        tls::tls_stream(stream, &profile.spec.host, self.tls.clone()).await?;
                    http_connect::negotiate(&mut stream, dest, auth.as_ref()).await?;
                    Ok(Box::new(stream) as Tunnel)
                }
                _ => Err(ProviderError::UnsupportedProvider),
            }
        })
        .await
        .map_err(|_| ProviderError::RouteTimeout)?
    }
}

impl NativeConnector {
    pub(crate) async fn https_status(
        &self,
        profile: &Profile,
        credential: Option<&Credential>,
        destination: &Destination,
        deadline: Duration,
    ) -> Result<u16, ProviderError> {
        use tokio::io::AsyncWriteExt;
        // A single overall deadline includes upstream negotiation, destination TLS
        // and the HTTP status read. The destination is never dialed independently.
        timeout(deadline,async{
            let tunnel=self.open_tunnel(profile,credential,destination,deadline).await?;
            let mut stream=tls::tls_stream(tunnel,destination.host(),self.tls.clone()).await?;
            let request=format!("GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: RoxiProxy-Probe/1\r\nAccept: */*\r\n\r\n",destination.authority());
            stream.write_all(request.as_bytes()).await.map_err(|_|ProviderError::ProbeResponse)?;
            let status=http_connect::read_status(&mut stream).await.map_err(|_|ProviderError::ProbeResponse)?;
            if status<200{return Err(ProviderError::ProbeResponse)}
            // Send TLS close_notify through both nested TLS layers before dropping.
            stream.shutdown().await.map_err(|_|ProviderError::ProbeResponse)?;
            Ok(status)
        }).await.map_err(|_|ProviderError::RouteTimeout)?
    }
}
