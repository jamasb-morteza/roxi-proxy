use crate::engines::models::{InstanceId, NativeSessionIdentity};
use roxiproxy_core::providers::models::{Credential, Destination};
use std::net::SocketAddr;

/// Trusted in-process access only. No serde or raw credential logging.
#[derive(Debug)]
pub struct NativeListenerAccess {
    pub identity: NativeSessionIdentity,
    pub(crate) generation: InstanceId,
    pub endpoint: SocketAddr,
    pub destination: Destination,
    pub credential: Credential,
}
