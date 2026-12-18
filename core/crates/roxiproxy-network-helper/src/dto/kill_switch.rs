use crate::models::KillSwitchTrigger;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelScopeCountersDto {
    pub scope_id: String,
    pub egress_packets: u64,
    pub egress_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    pub scope_attributed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KillSwitchStatusDto {
    pub scope_id: String,
    pub trigger: KillSwitchTrigger,
    pub active_scope_count: usize,
    pub revoked_scope_count: usize,
    pub whole_device_enabled: bool,
    pub fixture_only: bool,
    pub execution_authorized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CrashRecoveryReportDto {
    pub table_name: String,
    pub marker: String,
    pub prior_boot_retired: bool,
    pub quarantined_scope_count: usize,
    pub released: bool,
    pub fixture_only: bool,
    pub execution_authorized: bool,
}
