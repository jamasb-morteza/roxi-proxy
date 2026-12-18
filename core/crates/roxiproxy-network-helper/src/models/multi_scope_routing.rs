use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    net::{Ipv4Addr, Ipv6Addr},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeTrafficCaps {
    pub ipv4: bool,
    pub ipv6: bool,
    pub tcp: bool,
    pub udp: bool,
    pub quic: bool,
    pub dns: bool,
}

impl ScopeTrafficCaps {
    pub const ALL: Self = Self {
        ipv4: true,
        ipv6: true,
        tcp: true,
        udp: true,
        quic: true,
        dns: true,
    };

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.quic && !self.udp {
            return Err("quic requires udp capability");
        }
        if !self.ipv4 && !self.ipv6 {
            return Err("at least one ip family must be enabled");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScopeRoutingState {
    Active,
    RevokedFailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineBypassSpec {
    pub cgroup_rel_path: String,
    pub egress_ifname: String,
    pub ipv4_gateway: Ipv4Addr,
    pub ipv6_gateway: Ipv6Addr,
    pub fwmark: u32,
    pub table_id: u32,
    pub priority: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanBypassSpec {
    pub egress_ifname: String,
    pub ipv4_cidr: String,
    pub ipv6_cidr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedRouteEntry {
    pub scope_id: String,
    pub cgroup_rel_path: Option<String>,
    pub egress_ifname: String,
    pub ipv4_gateway: Option<Ipv4Addr>,
    pub ipv6_gateway: Option<Ipv6Addr>,
    pub fwmark: u32,
    pub table_id: u32,
    pub priority: u32,
    pub caps: ScopeTrafficCaps,
    pub state: ScopeRoutingState,
    pub is_whole_device: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiScopeRoutingPlan {
    pub table_name: String,
    pub marker: String,
    pub engine_bypass: EngineBypassSpec,
    pub lan_bypass: Option<LanBypassSpec>,
    pub scopes: Vec<ScopedRouteEntry>,
}

pub(crate) fn valid_nft_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && value.as_bytes()[0].is_ascii_alphabetic()
}

pub(crate) fn valid_marker(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'))
}

pub(crate) fn valid_ifname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value != "lo"
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(crate) fn valid_cgroup_rel_path(rel: &str) -> bool {
    !rel.is_empty()
        && rel.len() <= 256
        && !rel.starts_with('/')
        && !rel.ends_with('/')
        && rel
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-@.".contains(&b))
        && rel
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn cgroups_overlap(a: &str, b: &str) -> bool {
    a == b
        || a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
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

impl MultiScopeRoutingPlan {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !valid_nft_identifier(&self.table_name) {
            return Err("invalid table name");
        }
        if !valid_marker(&self.marker) {
            return Err("invalid ownership marker");
        }
        if !valid_cgroup_rel_path(&self.engine_bypass.cgroup_rel_path) {
            return Err("invalid engine bypass cgroup path");
        }
        if !valid_ifname(&self.engine_bypass.egress_ifname) {
            return Err("invalid engine bypass interface");
        }
        if self.engine_bypass.fwmark == 0
            || self.engine_bypass.priority == 0
            || !valid_table_id(self.engine_bypass.table_id)
        {
            return Err("invalid engine bypass routing identifiers");
        }

        if let Some(ref lan) = self.lan_bypass {
            if !valid_ifname(&lan.egress_ifname) {
                return Err("invalid lan bypass interface");
            }
            if lan.egress_ifname == self.engine_bypass.egress_ifname {
                return Err("lan bypass interface collides with engine bypass");
            }
            if !valid_cidr(&lan.ipv4_cidr, false) || !valid_cidr(&lan.ipv6_cidr, true) {
                return Err("invalid lan bypass cidr");
            }
        }

        let mut scope_ids = HashSet::new();
        let mut marks = HashSet::from([self.engine_bypass.fwmark]);
        let mut tables = HashSet::from([self.engine_bypass.table_id]);
        let mut priorities = HashSet::from([self.engine_bypass.priority]);
        let mut cgroups: Vec<&str> = vec![&self.engine_bypass.cgroup_rel_path];
        let mut whole_device_count = 0usize;

        for scope in &self.scopes {
            if scope.scope_id.is_empty()
                || scope.scope_id.len() > 64
                || !scope
                    .scope_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err("invalid scope id");
            }
            if !scope_ids.insert(scope.scope_id.as_str()) {
                return Err("duplicate scope id");
            }
            scope.caps.validate()?;
            if !valid_ifname(&scope.egress_ifname) {
                return Err("invalid scope egress interface");
            }
            if scope.egress_ifname == self.engine_bypass.egress_ifname {
                return Err("provider scope shares engine bypass interface");
            }
            if self
                .lan_bypass
                .as_ref()
                .is_some_and(|lan| lan.egress_ifname == scope.egress_ifname)
            {
                return Err("provider scope shares lan bypass interface");
            }
            if scope.fwmark == 0
                || scope.priority == 0
                || !valid_table_id(scope.table_id)
                || !marks.insert(scope.fwmark)
                || !tables.insert(scope.table_id)
                || !priorities.insert(scope.priority)
            {
                return Err("duplicate or invalid fwmark, table_id, or priority");
            }

            if scope.is_whole_device {
                whole_device_count += 1;
                if scope.cgroup_rel_path.is_some() {
                    return Err("whole-device scope must not bind to an app cgroup");
                }
            } else {
                let Some(ref rel) = scope.cgroup_rel_path else {
                    return Err("non-whole-device scope requires cgroup path");
                };
                if !valid_cgroup_rel_path(rel) {
                    return Err("invalid scope cgroup path");
                }
                if cgroups
                    .iter()
                    .any(|existing| cgroups_overlap(existing, rel))
                {
                    return Err("overlapping cgroup hierarchy across scopes");
                }
                cgroups.push(rel.as_str());
            }

            if scope.state == ScopeRoutingState::Active {
                if scope.caps.ipv4 && scope.ipv4_gateway.is_none() {
                    return Err("active ipv4 scope missing gateway");
                }
                if scope.caps.ipv6 && scope.ipv6_gateway.is_none() {
                    return Err("active ipv6 scope missing gateway");
                }
            }
        }

        if whole_device_count > 1 {
            return Err("multiple whole-device defaults");
        }

        Ok(())
    }
}
