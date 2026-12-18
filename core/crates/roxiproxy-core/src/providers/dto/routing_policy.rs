use crate::providers::models::{
    CoexistenceConflictKind, DnsPolicyMode, RoutingPrecedenceSource, TrafficCapabilityVerdict,
};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WholeDevicePolicyDto {
    pub schema_initialized: bool,
    pub revision: u64,
    pub enabled: bool,
    pub profile_id: Option<String>,
    pub profile_revision: Option<u64>,
    pub profile_label: Option<String>,
    pub profile_engine: Option<String>,
    pub profile_protocol: Option<String>,
    pub lan_bypass: bool,
    pub allow_ipv6: bool,
    pub allow_udp: bool,
    pub allow_quic: bool,
    pub dns_mode: DnsPolicyMode,
    pub requires_app_detection: bool,
    pub execution_authorized: bool,
    pub host_network_mutated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetWholeDevicePolicyInput {
    pub profile_id: String,
    pub profile_revision: u64,
    pub expected_revision: u64,
    pub lan_bypass: bool,
    pub allow_ipv6: bool,
    pub allow_udp: bool,
    pub allow_quic: bool,
    pub dns_mode: DnsPolicyMode,
    pub consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClearWholeDevicePolicyInput {
    pub expected_revision: u64,
    pub consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopeRoutingPlanEntry {
    pub target: String,
    pub source: RoutingPrecedenceSource,
    pub profile_id: Option<String>,
    pub profile_revision: Option<u64>,
    pub group_id: Option<String>,
    pub group_revision: Option<u64>,
    pub lan_bypass: bool,
    pub loopback_bypass: bool,
    pub verdicts: TrafficCapabilityVerdict,
    pub silent_direct_fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoutingCoexistencePlanDto {
    pub schema_version: u32,
    pub whole_device_requires_app_detection: bool,
    pub execution_authorized: bool,
    pub host_network_mutated: bool,
    pub precedence_order: Vec<RoutingPrecedenceSource>,
    pub whole_device: WholeDevicePolicyDto,
    pub scopes: Vec<ScopeRoutingPlanEntry>,
    pub conflicts: Vec<CoexistenceConflictKind>,
}
