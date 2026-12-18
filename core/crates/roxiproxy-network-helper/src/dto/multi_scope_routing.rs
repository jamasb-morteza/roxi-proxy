use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MultiScopeRoutingSummaryDto {
    pub table_name: String,
    pub marker: String,
    pub active_scope_count: usize,
    pub revoked_scope_count: usize,
    pub whole_device_enabled: bool,
    pub lan_bypass_enabled: bool,
    pub fixture_only: bool,
    pub execution_authorized: bool,
}
