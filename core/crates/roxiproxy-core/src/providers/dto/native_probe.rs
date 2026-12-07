use crate::providers::models::Protocol;
use serde::Serialize;
#[derive(Debug, Serialize)]
pub struct NativeProbeReport {
    pub profile_id: String,
    pub revision: u64,
    pub protocol: Protocol,
    pub destination: String,
    pub status: u16,
    pub latency_ms: u64,
    pub checked_at_ms: u64,
    pub route_verified: bool,
    pub response_success: bool,
}
