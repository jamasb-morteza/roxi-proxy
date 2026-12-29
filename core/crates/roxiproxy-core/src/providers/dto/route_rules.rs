use crate::providers::models::{
    DnsDecisionTarget, DnsRuleStrategy, RouteDecisionTarget, RouteDecisionTier, RouteMatcher,
    RouteRuleAction, RouteRuleConflictKind, RouteRuleMode, RouteRuleScope, RuleConflictSeverity,
};
use serde::Serialize;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteRuleSettingsDto {
    pub schema_initialized: bool,
    pub revision: u64,
    pub mode: RouteRuleMode,
    pub local_bypass: bool,
    pub iran_bypass: bool,
    pub dns_strategy: DnsRuleStrategy,
    pub iran_bundle_sha256: Option<String>,
    pub execution_authorized: bool,
    pub host_network_mutated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteRuleDto {
    pub id: String,
    pub priority: u32,
    pub enabled: bool,
    pub scope: String,
    pub action: RouteRuleAction,
    pub matcher: String,
    pub matcher_kind: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteRuleConflictDto {
    pub kind: RouteRuleConflictKind,
    pub severity: RuleConflictSeverity,
    pub primary_rule_id: Option<String>,
    pub secondary_rule_id: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteRuleSetSnapshotDto {
    pub schema_version: u32,
    pub settings: RouteRuleSettingsDto,
    pub rules: Vec<RouteRuleDto>,
    pub conflicts: Vec<RouteRuleConflictDto>,
    pub canonical_tier_order: Vec<RouteDecisionTier>,
    pub execution_authorized: bool,
    pub host_network_mutated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateRouteRuleSettingsInput {
    pub expected_revision: u64,
    pub mode: RouteRuleMode,
    pub local_bypass: bool,
    pub iran_bypass: bool,
    pub dns_strategy: DnsRuleStrategy,
    pub iran_bundle_sha256: Option<String>,
    pub consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddRouteRuleInput {
    pub expected_revision: u64,
    pub scope: RouteRuleScope,
    pub action: RouteRuleAction,
    pub matcher: RouteMatcher,
    pub priority: u32,
    pub enabled: bool,
    pub note: Option<String>,
    pub consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveRouteRuleInput {
    pub expected_revision: u64,
    pub rule_id: String,
    pub consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluateRouteQueryInput {
    pub domain: Option<String>,
    pub ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub is_udp: bool,
    pub is_dns: bool,
    pub app_id: Option<String>,
    pub group_id: Option<String>,
    pub is_engine_process: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteDecisionDto {
    pub target: RouteDecisionTarget,
    pub dns_target: DnsDecisionTarget,
    pub winning_tier: RouteDecisionTier,
    pub matched_rule_id: Option<String>,
    pub reason: String,
    pub silent_direct_fallback: bool,
    pub execution_authorized: bool,
    pub host_network_mutated: bool,
}
