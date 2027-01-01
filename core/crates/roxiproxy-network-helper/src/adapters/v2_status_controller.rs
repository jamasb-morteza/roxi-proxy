//! Default capability-free IPC v2 controller.
//! Always reports `routing_enabled: false, mutation_supported: false` and refuses
//! every mutating method with `NetworkHelperRefusalCode::MutationDisabled`.
use crate::{
    contracts::{ActivateRouteParams, NetworkHelperV2Controller, ProvisionScopeParams},
    models::Owner,
};
use roxiproxy_ipc::dto::{
    NETWORK_HELPER_VERSION_V2, NetworkHelperRefusalCode, NetworkHelperReplyV2, RevokeReasonV2,
    TunRouteModeV2, WholeDeviceTunStatusV2Dto,
};
use std::net::IpAddr;

#[derive(Debug, Default, Clone, Copy)]
pub struct MutationDisabledV2Controller;

impl NetworkHelperV2Controller for MutationDisabledV2Controller {
    fn status(&self, _owner: Owner) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::Status {
            routing_enabled: false,
            mutation_supported: false,
            ipc_version: NETWORK_HELPER_VERSION_V2,
            active_sessions: 0,
        }
    }

    fn provision_anchored_scope(
        &self,
        _owner: Owner,
        _params: ProvisionScopeParams<'_>,
    ) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::refused(
            NetworkHelperRefusalCode::MutationDisabled,
            "route mutation is disabled in capability-free status mode",
        )
    }

    fn activate_anchored_route(
        &self,
        _owner: Owner,
        _params: ActivateRouteParams<'_>,
    ) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::refused(
            NetworkHelperRefusalCode::MutationDisabled,
            "route mutation is disabled in capability-free status mode",
        )
    }

    fn verify_live_session(
        &self,
        _owner: Owner,
        _slot: u64,
        _generation: u64,
        _lease_id: &str,
        _expected_revision: u64,
    ) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::refused(
            NetworkHelperRefusalCode::MutationDisabled,
            "route mutation is disabled in capability-free status mode",
        )
    }

    fn revoke_anchored_route(
        &self,
        _owner: Owner,
        _slot: u64,
        _generation: u64,
        _lease_id: &str,
        _reason: RevokeReasonV2,
    ) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::refused(
            NetworkHelperRefusalCode::MutationDisabled,
            "route mutation is disabled in capability-free status mode",
        )
    }

    fn release_anchored_scope(
        &self,
        _owner: Owner,
        _slot: u64,
        _generation: u64,
        _lease_id: &str,
    ) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::refused(
            NetworkHelperRefusalCode::MutationDisabled,
            "route mutation is disabled in capability-free status mode",
        )
    }

    fn whole_device_tun_status(&self, _owner: Owner) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::WholeDeviceTunStatus(WholeDeviceTunStatusV2Dto::inactive(
            "whole-device TUN is disabled in capability-free status mode",
        ))
    }

    fn start_whole_device_tun(
        &self,
        _owner: Owner,
        _profile_id: &str,
        _profile_revision: u64,
        _loopback_port: u16,
        _bypass_ips: &[IpAddr],
        _route_mode: TunRouteModeV2,
    ) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::refused(
            NetworkHelperRefusalCode::MutationDisabled,
            "whole-device TUN is disabled in capability-free status mode",
        )
    }

    fn stop_whole_device_tun(&self, _owner: Owner) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::refused(
            NetworkHelperRefusalCode::MutationDisabled,
            "whole-device TUN is disabled in capability-free status mode",
        )
    }
}
