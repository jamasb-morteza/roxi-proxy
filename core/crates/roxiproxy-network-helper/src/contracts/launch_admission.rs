use super::BackendError;
use crate::models::{BridgeAttestationReceipt, ProviderBridgeBinding, RouteKey};
use roxiproxy_core::providers::models::{
    DaemonAdmissionTranscript, DaemonIncarnationChallenge, DaemonIncarnationProof,
    ScopeGuardStartRequest,
};
use std::fs::File;

pub trait DaemonIncarnationSigner: Send + Sync {
    fn sign_challenge(
        &self,
        challenge: &DaemonIncarnationChallenge,
        transcript: &DaemonAdmissionTranscript,
    ) -> Result<DaemonIncarnationProof, BackendError>;
}

pub trait ProviderBridgeAttestor: Send + Sync {
    fn verify_bridge_ready(
        &self,
        request: &ScopeGuardStartRequest,
        binding: &ProviderBridgeBinding,
    ) -> Result<BridgeAttestationReceipt, BackendError>;
}

pub trait NamespaceBridgePreparer: Send + Sync {
    fn prepare_namespace_bridge(
        &self,
        key: RouteKey,
        network_fd: &File,
        binding: &ProviderBridgeBinding,
    ) -> Result<(), BackendError>;
}
