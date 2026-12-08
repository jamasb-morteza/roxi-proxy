use crate::providers::models::ProfileSpec;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionRefreshInput {
    pub schema_version: u16,
    pub subscription_id: String,
    pub expected_revision: u64,
    pub items: Vec<SubscriptionRefreshEntry>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionRefreshEntry {
    pub source_key: String,
    pub expected_profile_revision: Option<u64>,
    pub spec: ProfileSpec,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshState {
    Added,
    Reattached,
    Updated,
    Unchanged,
    Detached,
}
#[derive(Debug, Serialize)]
pub struct RefreshRow {
    pub source_key: String,
    pub profile_id: Option<String>,
    pub profile_revision: Option<u64>,
    pub state: RefreshState,
}
#[derive(Debug, Serialize)]
pub struct SubscriptionRefreshPreview {
    pub subscription_id: String,
    pub revision: u64,
    pub rows: Vec<RefreshRow>,
    pub review_token: String,
    pub writes_performed: bool,
    pub runtime_ready: bool,
}
#[derive(Debug, Serialize)]
pub struct SubscriptionRefreshReceipt {
    pub subscription_id: String,
    pub revision: u64,
    pub rows: Vec<RefreshRow>,
    pub runtime_ready: bool,
}
