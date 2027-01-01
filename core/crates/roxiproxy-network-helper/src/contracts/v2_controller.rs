use crate::models::{Owner, RouteKey, SelectedProviderPlan};
use roxiproxy_core::providers::models::FileIdentityStamp;
use roxiproxy_ipc::dto::{
    DaemonAdmissionProofDto, DnsStrategyV2, NetworkHelperRefusalCode, NetworkHelperReplyV2,
    ProviderBridgeBindingV2Dto, RevokeReasonV2, TunRouteModeV2,
};
use std::{fs::File, net::IpAddr};

/// Host/fixture adapter supplying a validated `SelectedProviderPlan` and optional
/// private-netns link preparation for IPC v2 `ActivateAnchoredRoute`.
/// Untrusted IPC callers never submit raw routes or interface commands directly.
pub trait V2RoutePlanResolver: Send + Sync {
    fn resolve_route_plan(
        &self,
        binding: &ProviderBridgeBindingV2Dto,
        route_spec_digest: &str,
    ) -> Result<SelectedProviderPlan, NetworkHelperRefusalCode>;

    fn prepare_namespace_link(
        &self,
        _key: RouteKey,
        _net_file: &File,
        _binding: &ProviderBridgeBindingV2Dto,
    ) -> Result<(), NetworkHelperRefusalCode> {
        Ok(())
    }
}

pub struct ProvisionScopeParams<'a> {
    pub slot: u64,
    pub generation: u64,
    pub review_digest: &'a str,
    pub proof: &'a DaemonAdmissionProofDto,
    pub reviewed_executable_stamp: &'a FileIdentityStamp,
    pub argv_digest: &'a str,
}

pub struct ActivateRouteParams<'a> {
    pub slot: u64,
    pub generation: u64,
    pub route_spec_digest: &'a str,
    pub provider_bridge_binding: &'a ProviderBridgeBindingV2Dto,
    pub dns_strategy: DnsStrategyV2,
    pub proof: &'a DaemonAdmissionProofDto,
}

/// Backend boundary for IPC v2 anchored-scope lifecycle calls (`RP-06B.07`).
///
/// The default capability-free status service binds `MutationDisabledV2Controller`;
/// only an explicitly opted-in, capability-verified helper runtime may supply a
/// mutating implementation backed by `AnchoredRouteBackend` and `AnchoredLaunchScopeGuard`.
pub trait NetworkHelperV2Controller: Send + Sync {
    fn status(&self, owner: Owner) -> NetworkHelperReplyV2;

    fn provision_anchored_scope(
        &self,
        owner: Owner,
        params: ProvisionScopeParams<'_>,
    ) -> NetworkHelperReplyV2;

    fn activate_anchored_route(
        &self,
        owner: Owner,
        params: ActivateRouteParams<'_>,
    ) -> NetworkHelperReplyV2;

    fn verify_live_session(
        &self,
        owner: Owner,
        slot: u64,
        generation: u64,
        lease_id: &str,
        expected_revision: u64,
    ) -> NetworkHelperReplyV2;

    fn revoke_anchored_route(
        &self,
        owner: Owner,
        slot: u64,
        generation: u64,
        lease_id: &str,
        reason: RevokeReasonV2,
    ) -> NetworkHelperReplyV2;

    fn release_anchored_scope(
        &self,
        owner: Owner,
        slot: u64,
        generation: u64,
        lease_id: &str,
    ) -> NetworkHelperReplyV2;

    fn whole_device_tun_status(&self, owner: Owner) -> NetworkHelperReplyV2;

    fn start_whole_device_tun(
        &self,
        owner: Owner,
        profile_id: &str,
        profile_revision: u64,
        loopback_port: u16,
        bypass_ips: &[IpAddr],
        route_mode: TunRouteModeV2,
    ) -> NetworkHelperReplyV2;

    fn stop_whole_device_tun(&self, owner: Owner) -> NetworkHelperReplyV2;
}
