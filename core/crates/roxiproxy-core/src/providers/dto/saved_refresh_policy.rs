use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SavedRefreshPolicy {
    pub subscription_id: String,
    pub revision: i64,
    pub enabled: bool,
    pub interval_seconds: u32,
    pub retry_base_seconds: u32,
    pub retry_limit: u8,
}
