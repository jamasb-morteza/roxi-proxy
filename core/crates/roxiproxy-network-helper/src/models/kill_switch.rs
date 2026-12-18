use super::MultiScopeRoutingPlan;
use serde::{Deserialize, Serialize};

pub const MULTI_SCOPE_LEDGER_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchTrigger {
    ProxyProcessDied,
    ExactProbeFailed,
    DnsOrIpv6LeakBlocked,
    RevisionInvalidated,
    ManualEmergencyStop,
    ControllerCrashRecovery,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiScopeLedgerRecord {
    pub version: u32,
    pub boot_id: [u8; 16],
    pub plan: MultiScopeRoutingPlan,
    pub quarantined: bool,
    pub last_trigger: Option<KillSwitchTrigger>,
}
