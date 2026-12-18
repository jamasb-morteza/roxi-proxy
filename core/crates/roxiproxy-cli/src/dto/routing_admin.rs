use roxiproxy_core::providers::dto::{
    RoutingCoexistencePlanDto, RoutingObservabilitySnapshotDto, WholeDevicePolicyDto,
};
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoutingAdminResponse {
    Initialized { schema_version: u32 },
    WholeDevice(Box<WholeDevicePolicyDto>),
    Plan(Box<RoutingCoexistencePlanDto>),
    Observability(Box<RoutingObservabilitySnapshotDto>),
}
