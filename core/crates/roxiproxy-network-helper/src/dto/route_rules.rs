use crate::models::{KernelDnsStrategy, KernelRuleMode};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteRulesEnforcementSummaryDto {
    pub table_name: String,
    pub marker: String,
    pub mode: KernelRuleMode,
    pub dns_strategy: KernelDnsStrategy,
    pub rule_count: usize,
    pub iran_bypass_enabled: bool,
    pub fixture_only: bool,
    pub execution_authorized: bool,
    pub host_network_mutated: bool,
}
