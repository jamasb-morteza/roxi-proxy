use super::{AnchoredRoutePlanDto, Ipv4RouteTargetDto, Ipv6RouteTargetDto};
use crate::{
    contracts::BackendError,
    models::{LaunchAdmissionRecord, ProviderBridgeBinding, SelectedProviderPlan},
};
use roxiproxy_core::providers::models::{EngineId, ProfileId, ProxyOverlaySpec};
use std::path::PathBuf;

impl From<&SelectedProviderPlan> for AnchoredRoutePlanDto {
    fn from(plan: &SelectedProviderPlan) -> Self {
        Self {
            egress_ifname: plan.egress_ifname.clone(),
            ipv4: plan.ipv4.map(|v4| Ipv4RouteTargetDto {
                destination: v4.destination,
                prefix_len: v4.prefix_len,
                gateway: v4.gateway,
                source: v4.source,
            }),
            ipv6: plan.ipv6.map(|v6| Ipv6RouteTargetDto {
                destination: v6.destination,
                prefix_len: v6.prefix_len,
                gateway: v6.gateway,
                source: v6.source,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderBridgeBindingDto {
    pub profile_id: String,
    pub profile_revision: u64,
    pub engine_id: EngineId,
    pub bridge_generation: String,
    pub route_plan: AnchoredRoutePlanDto,
    pub proxy_overlay: Option<ProxyOverlaySpec>,
}

impl TryFrom<ProviderBridgeBindingDto> for ProviderBridgeBinding {
    type Error = BackendError;

    fn try_from(dto: ProviderBridgeBindingDto) -> Result<Self, Self::Error> {
        let profile_id = ProfileId::parse(&dto.profile_id).map_err(|_| BackendError)?;
        let route_plan = SelectedProviderPlan::try_from(dto.route_plan)?;
        let binding = Self {
            profile_id,
            profile_revision: dto.profile_revision,
            engine_id: dto.engine_id,
            bridge_generation: dto.bridge_generation,
            route_plan,
            proxy_overlay: dto.proxy_overlay,
        };
        binding.validate()?;
        Ok(binding)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredLaunchConfigDto {
    pub state_dir: PathBuf,
    pub app_data_dir: PathBuf,
    pub daemon_runtime_dir: PathBuf,
    pub gate_binary: PathBuf,
    pub allowed_uid: u32,
    pub slot: u64,
    pub starting_generation: u64,
    pub bridge: ProviderBridgeBindingDto,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinedLaunchAuditDto {
    pub slot: u64,
    pub generation: u64,
    pub application_id: String,
    pub application_revision: u64,
    pub profile_id: String,
    pub profile_revision: u64,
    pub daemon_pid: u32,
    pub daemon_start_ticks: u64,
    pub daemon_incarnation_id_hex: String,
    pub real_executable_path: PathBuf,
    pub bridge_generation: String,
    pub bridge_digest: String,
    pub egress_ifname: String,
    pub expanded_argv_digest: String,
}

impl From<&LaunchAdmissionRecord> for ConfinedLaunchAuditDto {
    fn from(record: &LaunchAdmissionRecord) -> Self {
        Self {
            slot: record.route_spec.key.slot,
            generation: record.route_spec.key.generation,
            application_id: record.application_id.clone(),
            application_revision: record.application_revision,
            profile_id: record.profile_id.clone(),
            profile_revision: record.profile_revision,
            daemon_pid: record.daemon_pid,
            daemon_start_ticks: record.daemon_start_ticks,
            daemon_incarnation_id_hex: record.daemon_incarnation_id_hex.clone(),
            real_executable_path: record.real_executable_path.clone(),
            bridge_generation: record.bridge_generation.clone(),
            bridge_digest: record.bridge_digest.clone(),
            egress_ifname: record.egress_ifname.clone(),
            expanded_argv_digest: record.expanded_argv_digest.clone(),
        }
    }
}
