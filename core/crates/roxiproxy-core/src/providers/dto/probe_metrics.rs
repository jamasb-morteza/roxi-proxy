use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LatencyMetrics {
    pub samples: usize,
    pub min_ms: Option<i64>,
    pub max_ms: Option<i64>,
    pub avg_ms: Option<f64>,
    pub p50_ms: Option<i64>,
    pub p95_ms: Option<i64>,
}
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProbeMetrics {
    pub samples: usize,
    pub successes: usize,
    pub failures: usize,
    pub success_rate_percent: Option<f64>,
    pub consecutive_failures: usize,
    pub failure_streak_may_be_longer: bool,
    pub latency: LatencyMetrics,
}
