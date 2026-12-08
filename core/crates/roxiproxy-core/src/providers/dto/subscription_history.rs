use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RefreshAttempt {
    pub sequence: i64,
    pub requested_revision: i64,
    pub committed_revision: Option<i64>,
    pub completed_at_ms: i64,
    pub duration_ms: i64,
    pub added: u32,
    pub updated: u32,
    pub unchanged: u32,
    pub detached: u32,
    pub error_code: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct SubscriptionHistory {
    pub subscription_id: String,
    pub attempts: Vec<RefreshAttempt>,
    pub next_before: Option<i64>,
    pub last_success_at_ms: Option<i64>,
    pub last_failure_at_ms: Option<i64>,
}
