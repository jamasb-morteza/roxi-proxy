use super::{ProbeAttempt, ProbeMetrics};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct SessionProbeAttempt {
    pub listener_generation: String,
    #[serde(flatten)]
    pub observation: ProbeAttempt,
}
#[derive(Debug, Serialize)]
pub struct SessionProbeHistory {
    pub profile_id: String,
    pub revision: u64,
    pub current_revision: u64,
    pub instance_id: String,
    pub incarnation: String,
    pub destination: String,
    pub attempts: Vec<SessionProbeAttempt>,
    pub next_before: Option<i64>,
    pub metrics: ProbeMetrics,
    pub route_authorized: bool,
}
