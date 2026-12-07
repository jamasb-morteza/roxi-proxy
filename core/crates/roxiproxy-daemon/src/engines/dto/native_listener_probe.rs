use crate::engines::models::{InstanceId, NativeSessionIdentity};
use roxiproxy_core::providers::dto::NativeProbeReport;
use std::net::SocketAddr;

/// Historical observation of the exact local endpoint, not permission to
/// launch other destinations or to reuse a stopped/replaced listener.
#[derive(Debug)]
pub struct NativeListenerProbe {
    pub identity: NativeSessionIdentity,
    pub listener_generation: InstanceId,
    pub endpoint: SocketAddr,
    pub observation: NativeProbeReport,
    pub route_authorized: bool,
}
