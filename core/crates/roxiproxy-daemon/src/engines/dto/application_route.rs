use roxiproxy_core::providers::dto::{ApplicationPreflightReview, NativeProbeReport};

/// Observation only. Neither endpoint access nor a general route grant.
#[derive(Debug, serde::Serialize)]
pub struct ApplicationRouteObservation {
    pub review: ApplicationPreflightReview,
    pub instance_id: String,
    pub incarnation: String,
    pub listener_generation: String,
    pub observation: NativeProbeReport,
    pub scope: &'static str,
    pub execution_authorized: bool,
    pub direct_fallback: bool,
}
