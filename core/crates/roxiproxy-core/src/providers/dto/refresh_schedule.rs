use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshScheduleState {
    Due,
    Waiting,
    RetryDue,
    RetryWaiting,
    ReviewRequired,
    RetryExhausted,
    ClockUncertain,
}
#[derive(Debug, Serialize)]
pub struct RefreshSchedule {
    pub subscription_id: String,
    pub state: RefreshScheduleState,
    pub assessed_at_ms: u64,
    pub next_review_at_ms: Option<u64>,
    pub consecutive_failures: u8,
    pub latest_error_code: Option<String>,
    pub automatic_apply_authorized: bool,
    pub background_worker_active: bool,
}
