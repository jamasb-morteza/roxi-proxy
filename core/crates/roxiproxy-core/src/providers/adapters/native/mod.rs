mod connector;
mod credentials;
mod http_connect;
mod socks5;
mod tls;
pub use connector::NativeConnector;
#[cfg(test)]
mod tests;

mod mtproto;
pub(crate) async fn probe_loopback_mtproto(
    port: u16,
    destination: &crate::providers::models::Destination,
    deadline: std::time::Duration,
) -> Result<(), crate::providers::errors::ProviderError> {
    use crate::providers::errors::ProviderError;
    tokio::time::timeout(deadline, async {
        let mut stream = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .map_err(|_| ProviderError::ProxyConnect)?;
        socks5::negotiate(&mut stream, destination, None).await?;
        mtproto::challenge(&mut stream).await
    })
    .await
    .map_err(|_| ProviderError::RouteTimeout)?
}
