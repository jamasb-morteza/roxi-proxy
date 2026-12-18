use super::ProfileId;
use crate::providers::errors::ProviderError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsPolicyMode {
    ProviderOnly,
    BlockAll,
}

impl DnsPolicyMode {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        match value {
            "provider_only" => Ok(Self::ProviderOnly),
            "block_all" => Ok(Self::BlockAll),
            _ => Err(ProviderError::InvalidField("dns_mode")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProviderOnly => "provider_only",
            Self::BlockAll => "block_all",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrafficCapabilities {
    pub ipv4: bool,
    pub ipv6: bool,
    pub tcp: bool,
    pub udp: bool,
    pub quic: bool,
    pub dns: bool,
}

impl TrafficCapabilities {
    pub const ALL: Self = Self {
        ipv4: true,
        ipv6: true,
        tcp: true,
        udp: true,
        quic: true,
        dns: true,
    };

    pub const NONE: Self = Self {
        ipv4: false,
        ipv6: false,
        tcp: false,
        udp: false,
        quic: false,
        dns: false,
    };

    pub fn validate(&self) -> Result<(), ProviderError> {
        if (self.quic && !self.udp) || (!self.ipv4 && !self.ipv6) {
            return Err(ProviderError::InvalidField("traffic_capabilities"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingPrecedenceSource {
    EngineBypass,
    Loopback,
    LanBypass,
    ApplicationGroup,
    Application,
    WholeDevice,
    Direct,
}

impl RoutingPrecedenceSource {
    pub const CANONICAL_ORDER: [Self; 7] = [
        Self::EngineBypass,
        Self::Loopback,
        Self::LanBypass,
        Self::ApplicationGroup,
        Self::Application,
        Self::WholeDevice,
        Self::Direct,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficDisposition {
    RoutedViaSelectedProvider,
    DirectLocalOrBypass,
    BlockedUnsupportedFailClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficCapabilityVerdict {
    pub ipv4: TrafficDisposition,
    pub ipv6: TrafficDisposition,
    pub tcp: TrafficDisposition,
    pub udp: TrafficDisposition,
    pub quic: TrafficDisposition,
    pub dns: TrafficDisposition,
}

impl TrafficCapabilityVerdict {
    pub fn all_blocked() -> Self {
        Self {
            ipv4: TrafficDisposition::BlockedUnsupportedFailClosed,
            ipv6: TrafficDisposition::BlockedUnsupportedFailClosed,
            tcp: TrafficDisposition::BlockedUnsupportedFailClosed,
            udp: TrafficDisposition::BlockedUnsupportedFailClosed,
            quic: TrafficDisposition::BlockedUnsupportedFailClosed,
            dns: TrafficDisposition::BlockedUnsupportedFailClosed,
        }
    }

    pub fn all_direct() -> Self {
        Self {
            ipv4: TrafficDisposition::DirectLocalOrBypass,
            ipv6: TrafficDisposition::DirectLocalOrBypass,
            tcp: TrafficDisposition::DirectLocalOrBypass,
            udp: TrafficDisposition::DirectLocalOrBypass,
            quic: TrafficDisposition::DirectLocalOrBypass,
            dns: TrafficDisposition::DirectLocalOrBypass,
        }
    }

    pub fn has_unsupported_blocked(&self) -> bool {
        [
            self.ipv4, self.ipv6, self.tcp, self.udp, self.quic, self.dns,
        ]
        .into_iter()
        .any(|d| d == TrafficDisposition::BlockedUnsupportedFailClosed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WholeDevicePolicyTarget<'a> {
    pub profile_id: &'a ProfileId,
    pub profile_revision: u64,
    pub lan_bypass: bool,
    pub allow_ipv6: bool,
    pub allow_udp: bool,
    pub allow_quic: bool,
    pub dns_mode: DnsPolicyMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WholeDevicePolicy {
    pub revision: u64,
    pub enabled: bool,
    pub profile_id: Option<ProfileId>,
    pub profile_revision: Option<u64>,
    pub lan_bypass: bool,
    pub allow_ipv6: bool,
    pub allow_udp: bool,
    pub allow_quic: bool,
    pub dns_mode: DnsPolicyMode,
}

impl WholeDevicePolicy {
    pub fn default_disabled() -> Self {
        Self {
            revision: 1,
            enabled: false,
            profile_id: None,
            profile_revision: None,
            lan_bypass: true,
            allow_ipv6: true,
            allow_udp: true,
            allow_quic: false,
            dns_mode: DnsPolicyMode::ProviderOnly,
        }
    }

    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.revision == 0 || (self.allow_quic && !self.allow_udp) {
            return Err(ProviderError::InvalidField("whole_device_policy"));
        }
        if self.enabled {
            if self.profile_id.is_none() || !matches!(self.profile_revision, Some(r) if r > 0) {
                return Err(ProviderError::InvalidField("whole_device_policy"));
            }
        } else if self.profile_id.is_some() || self.profile_revision.is_some() {
            return Err(ProviderError::InvalidField("whole_device_policy"));
        }
        Ok(())
    }

    pub fn requested_capabilities(&self) -> TrafficCapabilities {
        TrafficCapabilities {
            ipv4: true,
            ipv6: self.allow_ipv6,
            tcp: true,
            udp: self.allow_udp,
            quic: self.allow_udp && self.allow_quic,
            dns: self.dns_mode == DnsPolicyMode::ProviderOnly,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeCoexistenceInput {
    pub scope_id: String,
    pub cgroup_path: Option<String>,
    pub egress_ifname: String,
    pub fwmark: u32,
    pub table_id: u32,
    pub priority: u32,
    pub is_engine_bypass: bool,
    pub is_whole_device: bool,
    pub capabilities: TrafficCapabilities,
    pub lan_bypass: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoexistenceConflictKind {
    MissingEngineRecursionBypass,
    DuplicateScopeId,
    OverlappingCgroupScope,
    DuplicateFwmark,
    DuplicateTableId,
    DuplicatePriority,
    EngineSharesProviderInterface,
    MultipleWholeDeviceDefaults,
    InvalidCapabilities,
    StaleRevision,
}

/// Evaluate requested capabilities against provider capabilities with zero silent direct fallback.
pub fn evaluate_traffic_capabilities(
    requested: TrafficCapabilities,
    provider: TrafficCapabilities,
    dns_mode: DnsPolicyMode,
) -> TrafficCapabilityVerdict {
    let pick = |req: bool, sup: bool| {
        if req && sup {
            TrafficDisposition::RoutedViaSelectedProvider
        } else {
            TrafficDisposition::BlockedUnsupportedFailClosed
        }
    };
    TrafficCapabilityVerdict {
        ipv4: pick(requested.ipv4, provider.ipv4),
        ipv6: pick(requested.ipv6, provider.ipv6),
        tcp: pick(requested.tcp, provider.tcp),
        udp: pick(requested.udp, provider.udp),
        quic: pick(
            requested.quic && requested.udp,
            provider.quic && provider.udp,
        ),
        dns: match dns_mode {
            DnsPolicyMode::BlockAll => TrafficDisposition::BlockedUnsupportedFailClosed,
            DnsPolicyMode::ProviderOnly => pick(requested.dns, provider.dns),
        },
    }
}

fn cgroup_components(path: &str) -> Vec<&str> {
    path.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

fn push_unique_conflict(out: &mut Vec<CoexistenceConflictKind>, conflict: CoexistenceConflictKind) {
    if !out.contains(&conflict) {
        out.push(conflict);
    }
}

/// Static coexistence validation across engine bypass, scoped overrides, and whole-device default.
pub fn validate_coexistence(scopes: &[ScopeCoexistenceInput]) -> Vec<CoexistenceConflictKind> {
    let mut conflicts = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut seen_marks = HashSet::new();
    let mut seen_tables = HashSet::new();
    let mut seen_prios = HashSet::new();
    let mut engine_ifaces = HashSet::new();
    let mut routed_ifaces = HashSet::new();
    let mut cgroup_paths: Vec<Vec<&str>> = Vec::new();
    let mut whole_device_count = 0usize;
    let mut engine_bypass_count = 0usize;

    for scope in scopes {
        if scope.scope_id.is_empty() || !seen_ids.insert(scope.scope_id.as_str()) {
            push_unique_conflict(&mut conflicts, CoexistenceConflictKind::DuplicateScopeId);
        }
        if scope.fwmark == 0 || !seen_marks.insert(scope.fwmark) {
            push_unique_conflict(&mut conflicts, CoexistenceConflictKind::DuplicateFwmark);
        }
        if scope.table_id == 0 || !seen_tables.insert(scope.table_id) {
            push_unique_conflict(&mut conflicts, CoexistenceConflictKind::DuplicateTableId);
        }
        if scope.priority == 0 || !seen_prios.insert(scope.priority) {
            push_unique_conflict(&mut conflicts, CoexistenceConflictKind::DuplicatePriority);
        }

        if scope.is_engine_bypass {
            engine_bypass_count += 1;
            engine_ifaces.insert(scope.egress_ifname.as_str());
        } else {
            routed_ifaces.insert(scope.egress_ifname.as_str());
            if scope.capabilities.validate().is_err() {
                push_unique_conflict(&mut conflicts, CoexistenceConflictKind::InvalidCapabilities);
            }
        }

        if scope.is_whole_device {
            whole_device_count += 1;
            if scope.cgroup_path.is_some() {
                push_unique_conflict(
                    &mut conflicts,
                    CoexistenceConflictKind::OverlappingCgroupScope,
                );
            }
        } else {
            match scope.cgroup_path.as_deref() {
                Some(raw) => {
                    let comps = cgroup_components(raw);
                    if comps.is_empty() {
                        push_unique_conflict(
                            &mut conflicts,
                            CoexistenceConflictKind::OverlappingCgroupScope,
                        );
                    } else {
                        if cgroup_paths
                            .iter()
                            .any(|prev| prev.starts_with(&comps) || comps.starts_with(prev))
                        {
                            push_unique_conflict(
                                &mut conflicts,
                                CoexistenceConflictKind::OverlappingCgroupScope,
                            );
                        }
                        cgroup_paths.push(comps);
                    }
                }
                None => push_unique_conflict(
                    &mut conflicts,
                    CoexistenceConflictKind::OverlappingCgroupScope,
                ),
            }
        }
    }

    if whole_device_count > 1 {
        push_unique_conflict(
            &mut conflicts,
            CoexistenceConflictKind::MultipleWholeDeviceDefaults,
        );
    }
    if whole_device_count > 0 && engine_bypass_count == 0 {
        push_unique_conflict(
            &mut conflicts,
            CoexistenceConflictKind::MissingEngineRecursionBypass,
        );
    }
    if !engine_ifaces.is_disjoint(&routed_ifaces) {
        push_unique_conflict(
            &mut conflicts,
            CoexistenceConflictKind::EngineSharesProviderInterface,
        );
    }
    conflicts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_verdicts_never_fall_back_to_direct() {
        let provider_v4_tcp_dns = TrafficCapabilities {
            ipv4: true,
            ipv6: false,
            tcp: true,
            udp: false,
            quic: false,
            dns: true,
        };
        let v = evaluate_traffic_capabilities(
            TrafficCapabilities::ALL,
            provider_v4_tcp_dns,
            DnsPolicyMode::ProviderOnly,
        );
        assert_eq!(v.ipv4, TrafficDisposition::RoutedViaSelectedProvider);
        assert_eq!(v.tcp, TrafficDisposition::RoutedViaSelectedProvider);
        assert_eq!(v.dns, TrafficDisposition::RoutedViaSelectedProvider);
        assert_eq!(v.ipv6, TrafficDisposition::BlockedUnsupportedFailClosed);
        assert_eq!(v.udp, TrafficDisposition::BlockedUnsupportedFailClosed);
        assert_eq!(v.quic, TrafficDisposition::BlockedUnsupportedFailClosed);
        assert!(v.has_unsupported_blocked());

        let v_block_dns = evaluate_traffic_capabilities(
            TrafficCapabilities::ALL,
            TrafficCapabilities::ALL,
            DnsPolicyMode::BlockAll,
        );
        assert_eq!(
            v_block_dns.dns,
            TrafficDisposition::BlockedUnsupportedFailClosed
        );
    }

    #[test]
    fn coexistence_validator_catches_recursion_overlaps_and_id_collisions() {
        let engine = ScopeCoexistenceInput {
            scope_id: "engine".into(),
            cgroup_path: Some("roxiproxy.slice/engine.scope".into()),
            egress_ifname: "rp_dir".into(),
            fwmark: 0x1001,
            table_id: 40001,
            priority: 15001,
            is_engine_bypass: true,
            is_whole_device: false,
            capabilities: TrafficCapabilities::ALL,
            lan_bypass: true,
        };
        let wd = ScopeCoexistenceInput {
            scope_id: "whole-device".into(),
            cgroup_path: None,
            egress_ifname: "rp_wd".into(),
            fwmark: 0x1002,
            table_id: 40002,
            priority: 15002,
            is_engine_bypass: false,
            is_whole_device: true,
            capabilities: TrafficCapabilities::ALL,
            lan_bypass: true,
        };
        assert!(validate_coexistence(&[engine.clone(), wd.clone()]).is_empty());

        // Missing engine bypass with whole-device active.
        assert_eq!(
            validate_coexistence(std::slice::from_ref(&wd)),
            vec![CoexistenceConflictKind::MissingEngineRecursionBypass]
        );

        // Nested cgroup paths + engine sharing provider interface + duplicate mark/table/prio.
        let mut bad_app = ScopeCoexistenceInput {
            scope_id: "app".into(),
            cgroup_path: Some("roxiproxy.slice/engine.scope/child".into()),
            egress_ifname: "rp_dir".into(),
            fwmark: 0x1002,
            table_id: 40002,
            priority: 15002,
            is_engine_bypass: false,
            is_whole_device: false,
            capabilities: TrafficCapabilities {
                quic: true,
                udp: false,
                ..TrafficCapabilities::ALL
            },
            lan_bypass: false,
        };
        let c = validate_coexistence(&[engine, wd, bad_app.clone()]);
        assert!(c.contains(&CoexistenceConflictKind::OverlappingCgroupScope));
        assert!(c.contains(&CoexistenceConflictKind::EngineSharesProviderInterface));
        assert!(c.contains(&CoexistenceConflictKind::DuplicateFwmark));
        assert!(c.contains(&CoexistenceConflictKind::DuplicateTableId));
        assert!(c.contains(&CoexistenceConflictKind::DuplicatePriority));
        assert!(c.contains(&CoexistenceConflictKind::InvalidCapabilities));

        bad_app.fwmark = 0x1003;
        bad_app.table_id = 40003;
        bad_app.priority = 15003;
        bad_app.egress_ifname = "rp_p1".into();
        bad_app.cgroup_path = Some("roxiproxy.slice/app.scope".into());
        bad_app.capabilities = TrafficCapabilities::ALL;
        assert!(validate_coexistence(&[bad_app]).is_empty());
    }
}
