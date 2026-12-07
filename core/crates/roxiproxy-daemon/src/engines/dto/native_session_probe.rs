use crate::engines::models::NativeSessionIdentity;
use roxiproxy_core::providers::dto::NativeProbeReport;

/// Internal diagnostic result, not a wire DTO or permission to launch apps.
#[derive(Debug)]
pub struct NativeSessionProbe {
    pub identity: NativeSessionIdentity,
    pub observation: NativeProbeReport,
    pub route_authorized: bool,
}
