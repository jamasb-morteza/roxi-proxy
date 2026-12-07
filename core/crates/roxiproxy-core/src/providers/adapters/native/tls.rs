use crate::providers::errors::ProviderError;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsConnector, client::TlsStream};

pub(super) fn public_roots() -> Arc<ClientConfig> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("supported TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}
pub(crate) async fn tls_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    host: &str,
    config: Arc<ClientConfig>,
) -> Result<TlsStream<S>, ProviderError> {
    let name = ServerName::try_from(host.to_owned()).map_err(|_| ProviderError::TlsVerification)?;
    TlsConnector::from(config)
        .connect(name, stream)
        .await
        .map_err(|_| ProviderError::TlsVerification)
}
