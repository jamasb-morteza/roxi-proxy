use crate::providers::models::{
    KillSwitchScopeKind, RouteFailureCode, RouteFailureDomain, RouteObservabilityState,
};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScopeCountersDto {
    pub egress_packets: u64,
    pub egress_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    pub leak_packets: u64,
    pub scope_attributed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExactProbeEvidenceDto {
    pub profile_id: String,
    pub profile_revision: u64,
    pub destination: String,
    pub protocol: String,
    pub route_verified: bool,
    pub response_success: bool,
    pub latency_ms: u64,
    pub checked_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SanitizedFailureDto {
    pub domain: RouteFailureDomain,
    pub code: RouteFailureCode,
    pub summary: String,
    pub redacted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopeObservabilityReportDto {
    pub target: String,
    pub scope_kind: KillSwitchScopeKind,
    pub state: RouteObservabilityState,
    pub configured: bool,
    pub active: bool,
    pub effectively_routed: bool,
    pub launch_guard_only: bool,
    pub runtime_kill_switch_enforced: bool,
    pub profile_id: Option<String>,
    pub profile_revision: Option<u64>,
    pub counters: Option<ScopeCountersDto>,
    pub probe: Option<ExactProbeEvidenceDto>,
    pub failure: Option<SanitizedFailureDto>,
    pub silent_direct_fallback: bool,
    pub execution_authorized: bool,
    pub host_network_mutated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoutingObservabilitySnapshotDto {
    pub schema_version: u32,
    pub scopes: Vec<ScopeObservabilityReportDto>,
    pub execution_authorized: bool,
    pub host_network_mutated: bool,
}
