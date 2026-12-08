use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeAttempt {
    pub sequence: i64,
    pub protocol: String,
    pub completed_at_ms: i64,
    pub duration_ms: i64,
    pub status: Option<u16>,
    pub latency_ms: Option<i64>,
    pub error_code: Option<String>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeFreshness {
    Unchecked,
    RecentSuccess,
    RecentFailure,
    Expired,
    StaleRevision,
    ClockUncertain,
}
#[derive(Debug, Serialize)]
pub struct ProbeHistory {
    pub profile_id: String,
    pub revision: u64,
    pub current_revision: u64,
    pub destination: String,
    pub attempts: Vec<ProbeAttempt>,
    pub next_before: Option<i64>,
    pub latest: Option<ProbeAttempt>,
    pub freshness: ProbeFreshness,
    pub age_ms: Option<i64>,
    pub route_authorized: bool,
    pub metrics: super::ProbeMetrics,
}
