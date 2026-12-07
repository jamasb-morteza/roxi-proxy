use crate::providers::{
    errors::ProviderError,
    models::{Credential, Destination, Profile},
};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait TunnelStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> TunnelStream for T {}
pub type Tunnel = Box<dyn TunnelStream>;

/// One explicit TCP tunnel, without advertising a reusable listener or a
/// general-purpose route capability. Dropping the stream closes the tunnel.
pub trait TunnelConnector: Send + Sync {
    fn open_tunnel(
        &self,
        profile: &Profile,
        credential: Option<&Credential>,
        destination: &Destination,
        deadline: Duration,
    ) -> impl Future<Output = Result<Tunnel, ProviderError>> + Send;
}
