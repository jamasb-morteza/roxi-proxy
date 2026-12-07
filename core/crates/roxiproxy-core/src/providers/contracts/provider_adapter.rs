use crate::providers::{
    errors::ProviderError,
    models::{Credential, EngineId, Profile, Protocol, RouteCapabilities},
};
use std::net::SocketAddr;

/// A runtime endpoint is not always a SOCKS server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteEndpoint {
    Socks5(SocketAddr),
    HttpConnect(SocketAddr),
    HttpsConnect(SocketAddr),
    Interface(String),
    NativeRouting,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSession {
    pub instance_id: String,
    pub endpoint: RouteEndpoint,
    pub capabilities: RouteCapabilities,
}

/// Concrete adapters must provide protocol validation. Runtime methods fail
/// explicitly by default; metadata registration never creates an adapter.
pub trait ProviderAdapter: Send + Sync {
    fn engine(&self) -> EngineId;
    fn protocol(&self) -> Protocol;
    fn validate(
        &self,
        profile: &Profile,
        credential: Option<&Credential>,
    ) -> Result<(), ProviderError>;
    fn connect(
        &self,
        _profile: &Profile,
        _credential: Option<&Credential>,
    ) -> impl Future<Output = Result<RouteSession, ProviderError>> + Send {
        async { Err(ProviderError::UnsupportedOperation) }
    }
    fn disconnect(
        &self,
        _session: &RouteSession,
    ) -> impl Future<Output = Result<(), ProviderError>> + Send {
        async { Err(ProviderError::UnsupportedOperation) }
    }
    fn probe(
        &self,
        _session: &RouteSession,
    ) -> impl Future<Output = Result<(), ProviderError>> + Send {
        async { Err(ProviderError::UnsupportedOperation) }
    }
}
