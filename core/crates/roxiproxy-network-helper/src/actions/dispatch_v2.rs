//! Strict fail-closed dispatcher for IPC v2 (`NETWORK_HELPER_VERSION_V2 = 2`).
//!
//! Enforces version matching, non-zero request IDs, bounded digest/identifier formats,
//! and explicit caller consent before invoking the injected `NetworkHelperV2Controller`.
use crate::{
    contracts::{ActivateRouteParams, NetworkHelperV2Controller, ProvisionScopeParams},
    models::Owner,
};
use roxiproxy_ipc::dto::{
    MAX_TUN_BYPASS_IPS, NETWORK_HELPER_VERSION_V2, NetworkHelperMethodV2, NetworkHelperRefusalCode,
    NetworkHelperReplyV2, NetworkHelperRequestV2, NetworkHelperResponseV2, is_sha256_hex,
    is_valid_bypass_ip, is_valid_identifier, is_valid_lease_id,
};

pub fn dispatch_v2(
    owner: Owner,
    request: NetworkHelperRequestV2,
    controller: &dyn NetworkHelperV2Controller,
) -> NetworkHelperResponseV2 {
    let reply = if request.version != NETWORK_HELPER_VERSION_V2 {
        NetworkHelperReplyV2::refused(
            NetworkHelperRefusalCode::VersionMismatch,
            "unsupported network helper IPC version",
        )
    } else if request.id == 0 {
        NetworkHelperReplyV2::refused(
            NetworkHelperRefusalCode::InvalidRequest,
            "request id must be non-zero",
        )
    } else {
        match request.body {
            NetworkHelperMethodV2::Status {} => controller.status(owner),
            NetworkHelperMethodV2::ProvisionAnchoredScope {
                slot,
                generation,
                review_digest,
                consent,
                daemon_admission_proof,
                reviewed_executable_stamp,
                argv_digest,
            } => {
                if !consent {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::ConsentRequired,
                        "explicit consent is required to provision an anchored scope",
                    )
                } else if slot == 0
                    || generation == 0
                    || !is_sha256_hex(&review_digest)
                    || !is_sha256_hex(&argv_digest)
                    || !daemon_admission_proof.validate()
                {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::InvalidRequest,
                        "invalid provision request fields or digests",
                    )
                } else if daemon_admission_proof.expanded_argv_digest != argv_digest {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::InvalidRequest,
                        "argv digest does not match admission proof",
                    )
                } else if daemon_admission_proof.real_executable_stamp != reviewed_executable_stamp
                {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::ExecutableRejected,
                        "reviewed executable stamp does not match admission proof",
                    )
                } else {
                    controller.provision_anchored_scope(
                        owner,
                        ProvisionScopeParams {
                            slot,
                            generation,
                            review_digest: &review_digest,
                            proof: &daemon_admission_proof,
                            reviewed_executable_stamp: &reviewed_executable_stamp,
                            argv_digest: &argv_digest,
                        },
                    )
                }
            }
            NetworkHelperMethodV2::ActivateAnchoredRoute {
                slot,
                generation,
                route_spec_digest,
                provider_bridge_binding,
                dns_strategy,
                consent,
                daemon_admission_proof,
            } => {
                if !consent {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::ConsentRequired,
                        "explicit consent is required to activate an anchored route",
                    )
                } else if slot == 0
                    || generation == 0
                    || !is_sha256_hex(&route_spec_digest)
                    || !provider_bridge_binding.validate()
                    || !daemon_admission_proof.validate()
                {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::InvalidRequest,
                        "invalid activation request fields or digests",
                    )
                } else if daemon_admission_proof.profile_id != provider_bridge_binding.profile_id
                    || daemon_admission_proof.profile_revision
                        != provider_bridge_binding.profile_revision
                {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::RevisionStale,
                        "admission proof profile binding does not match route binding",
                    )
                } else if daemon_admission_proof.bridge_digest
                    != provider_bridge_binding.bridge_digest
                {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::InvalidRequest,
                        "bridge digest does not match admission proof",
                    )
                } else {
                    controller.activate_anchored_route(
                        owner,
                        ActivateRouteParams {
                            slot,
                            generation,
                            route_spec_digest: &route_spec_digest,
                            provider_bridge_binding: &provider_bridge_binding,
                            dns_strategy,
                            proof: &daemon_admission_proof,
                        },
                    )
                }
            }
            NetworkHelperMethodV2::VerifyLiveSession {
                slot,
                generation,
                lease_id,
                expected_revision,
            } => {
                if slot == 0
                    || generation == 0
                    || expected_revision == 0
                    || !is_valid_lease_id(&lease_id)
                {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::InvalidRequest,
                        "invalid session verification fields",
                    )
                } else {
                    controller.verify_live_session(
                        owner,
                        slot,
                        generation,
                        &lease_id,
                        expected_revision,
                    )
                }
            }
            NetworkHelperMethodV2::RevokeAnchoredRoute {
                slot,
                generation,
                lease_id,
                reason,
            } => {
                if slot == 0 || generation == 0 || !is_valid_lease_id(&lease_id) {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::InvalidRequest,
                        "invalid revoke request fields",
                    )
                } else {
                    controller.revoke_anchored_route(owner, slot, generation, &lease_id, reason)
                }
            }
            NetworkHelperMethodV2::ReleaseAnchoredScope {
                slot,
                generation,
                lease_id,
            } => {
                if slot == 0 || generation == 0 || !is_valid_lease_id(&lease_id) {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::InvalidRequest,
                        "invalid release request fields",
                    )
                } else {
                    controller.release_anchored_scope(owner, slot, generation, &lease_id)
                }
            }
            NetworkHelperMethodV2::WholeDeviceTunStatus {} => {
                controller.whole_device_tun_status(owner)
            }
            NetworkHelperMethodV2::StartWholeDeviceTun {
                profile_id,
                profile_revision,
                loopback_port,
                bypass_ips,
                route_mode,
                consent,
            } => {
                if !consent {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::ConsentRequired,
                        "explicit consent is required to enable whole-device TUN",
                    )
                } else if !is_valid_identifier(&profile_id, 128)
                    || profile_revision == 0
                    || loopback_port == 0
                    || bypass_ips.is_empty()
                    || bypass_ips.len() > MAX_TUN_BYPASS_IPS
                    || !bypass_ips.iter().copied().all(is_valid_bypass_ip)
                {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::InvalidRequest,
                        "invalid whole-device TUN start fields",
                    )
                } else {
                    controller.start_whole_device_tun(
                        owner,
                        &profile_id,
                        profile_revision,
                        loopback_port,
                        &bypass_ips,
                        route_mode,
                    )
                }
            }
            NetworkHelperMethodV2::StopWholeDeviceTun { consent } => {
                if !consent {
                    NetworkHelperReplyV2::refused(
                        NetworkHelperRefusalCode::ConsentRequired,
                        "explicit consent is required to disable whole-device TUN",
                    )
                } else {
                    controller.stop_whole_device_tun(owner)
                }
            }
        }
    };

    NetworkHelperResponseV2 {
        version: NETWORK_HELPER_VERSION_V2,
        id: request.id,
        reply,
    }
}
