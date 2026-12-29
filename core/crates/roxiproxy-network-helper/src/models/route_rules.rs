use super::multi_scope_routing::{
    MultiScopeRoutingPlan, ScopeRoutingState, valid_cgroup_rel_path, valid_ifname,
    valid_nft_identifier,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    net::{Ipv4Addr, Ipv6Addr},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelRuleMode {
    Global,
    IncludeOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelDnsStrategy {
    ProviderOnly,
    SplitByRule,
    BlockAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationRuleAction {
    Include,
    Exclude,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectBypassSpec {
    pub egress_ifname: String,
    pub ipv4_gateway: Ipv4Addr,
    pub ipv6_gateway: Ipv6Addr,
    pub fwmark: u32,
    pub table_id: u32,
    pub priority: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountryBypassSpec {
    pub tag: String,
    pub ipv4_cidrs: Vec<String>,
    pub ipv6_cidrs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationRuleEntry {
    pub rule_id: String,
    pub cgroup_rel_path: Option<String>,
    pub target_scope_id: Option<String>,
    pub cidr: String,
    pub is_ipv6: bool,
    pub action: DestinationRuleAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRulesEnforcementPlan {
    pub base: MultiScopeRoutingPlan,
    pub mode: KernelRuleMode,
    pub dns_strategy: KernelDnsStrategy,
    pub direct_bypass: DirectBypassSpec,
    pub iran_bypass: Option<CountryBypassSpec>,
    pub rules: Vec<DestinationRuleEntry>,
}

fn valid_cidr(cidr: &str, v6: bool) -> bool {
    let Some((addr_s, prefix_s)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_s.parse::<u8>() else {
        return false;
    };
    if v6 {
        addr_s.parse::<Ipv6Addr>().is_ok() && (1..=128).contains(&prefix)
    } else {
        addr_s.parse::<Ipv4Addr>().is_ok() && (1..=32).contains(&prefix)
    }
}

fn valid_table_id(table_id: u32) -> bool {
    table_id != 0 && !matches!(table_id, 253..=255)
}

impl RouteRulesEnforcementPlan {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.base.validate()?;

        if !valid_ifname(&self.direct_bypass.egress_ifname) {
            return Err("invalid direct bypass interface");
        }
        if self.direct_bypass.fwmark == 0
            || self.direct_bypass.priority == 0
            || !valid_table_id(self.direct_bypass.table_id)
        {
            return Err("invalid direct bypass policy routing parameters");
        }

        // Direct bypass must not collide with any provider scope interface, fwmark, table, or priority.
        if self.direct_bypass.fwmark == self.base.engine_bypass.fwmark
            || self.direct_bypass.table_id == self.base.engine_bypass.table_id
            || self.direct_bypass.priority == self.base.engine_bypass.priority
        {
            return Err("direct bypass collides with engine bypass");
        }
        for scope in &self.base.scopes {
            if scope.egress_ifname == self.direct_bypass.egress_ifname {
                return Err("direct bypass interface collides with provider scope interface");
            }
            if scope.fwmark == self.direct_bypass.fwmark
                || scope.table_id == self.direct_bypass.table_id
                || scope.priority == self.direct_bypass.priority
            {
                return Err("direct bypass policy routing collides with provider scope");
            }
        }

        if let Some(ref iran) = self.iran_bypass {
            if !valid_nft_identifier(&iran.tag) {
                return Err("invalid country bypass tag");
            }
            if iran.ipv4_cidrs.is_empty() && iran.ipv6_cidrs.is_empty() {
                return Err("country bypass must contain at least one cidr");
            }
            for cidr in &iran.ipv4_cidrs {
                if !valid_cidr(cidr, false) {
                    return Err("invalid country bypass ipv4 cidr");
                }
            }
            for cidr in &iran.ipv6_cidrs {
                if !valid_cidr(cidr, true) {
                    return Err("invalid country bypass ipv6 cidr");
                }
            }
        }

        let mut seen_ids = HashSet::new();
        for rule in &self.rules {
            if !valid_nft_identifier(&rule.rule_id) || !seen_ids.insert(rule.rule_id.as_str()) {
                return Err("invalid or duplicate destination rule id");
            }
            if !valid_cidr(&rule.cidr, rule.is_ipv6) {
                return Err("invalid destination rule cidr");
            }
            if let Some(ref cg) = rule.cgroup_rel_path {
                if !valid_cgroup_rel_path(cg) {
                    return Err("invalid destination rule cgroup path");
                }
                if cg == &self.base.engine_bypass.cgroup_rel_path {
                    return Err("destination rule cannot target engine bypass cgroup");
                }
            }
            match rule.action {
                DestinationRuleAction::Include => {
                    let target_id = rule
                        .target_scope_id
                        .as_deref()
                        .ok_or("include rule requires target_scope_id")?;
                    let scope = self
                        .base
                        .scopes
                        .iter()
                        .find(|s| s.scope_id == target_id)
                        .ok_or("include rule references unknown scope")?;
                    if scope.state != ScopeRoutingState::Active {
                        return Err("include rule cannot target revoked scope");
                    }
                }
                DestinationRuleAction::Exclude | DestinationRuleAction::Block => {
                    if rule.target_scope_id.is_some() {
                        return Err("exclude/block rule must not set target_scope_id");
                    }
                }
            }
        }

        Ok(())
    }
}
