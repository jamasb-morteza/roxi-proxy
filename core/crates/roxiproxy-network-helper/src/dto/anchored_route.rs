use super::CombinedRecoveryStatus;
use crate::{
    contracts::BackendError,
    models::{Ipv4RouteTarget, Ipv6RouteTarget, RouteKey, SelectedProviderPlan},
};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv4RouteTargetDto {
    pub destination: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub source: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6RouteTargetDto {
    pub destination: Ipv6Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv6Addr>,
    pub source: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchoredRoutePlanDto {
    pub egress_ifname: String,
    pub ipv4: Option<Ipv4RouteTargetDto>,
    pub ipv6: Option<Ipv6RouteTargetDto>,
}

impl TryFrom<AnchoredRoutePlanDto> for SelectedProviderPlan {
    type Error = BackendError;

    fn try_from(dto: AnchoredRoutePlanDto) -> Result<Self, Self::Error> {
        let plan = Self {
            egress_ifname: dto.egress_ifname,
            ipv4: dto.ipv4.map(|v4| Ipv4RouteTarget {
                destination: v4.destination,
                prefix_len: v4.prefix_len,
                gateway: v4.gateway,
                source: v4.source,
            }),
            ipv6: dto.ipv6.map(|v6| Ipv6RouteTarget {
                destination: v6.destination,
                prefix_len: v6.prefix_len,
                gateway: v6.gateway,
                source: v6.source,
            }),
        };
        plan.validate()?;
        Ok(plan)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredRouteRecoveryReport {
    pub recovered_keys: Vec<RouteKey>,
    pub released_key: Option<RouteKey>,
    pub scope_status: Option<CombinedRecoveryStatus>,
}
