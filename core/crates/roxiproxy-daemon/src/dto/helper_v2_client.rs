//! Typed DTOs for the daemon's opt-in IPC v2 network-helper client (`RP-06B.07`).
use roxiproxy_core::providers::models::FileIdentityStamp;
use roxiproxy_ipc::dto::{DnsStrategyV2, ProviderBridgeBindingV2Dto};
use std::{path::PathBuf, time::Duration};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperV2ClientConfig {
    pub service_socket: PathBuf,
    pub handoff_socket: PathBuf,
    pub expected_uid: u32,
    pub expected_pid: Option<u32>,
    pub deadline: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperV2ScopeTarget {
    pub slot: u64,
    pub generation: u64,
    pub application_id: String,
    pub application_revision: u64,
    pub group_id: Option<String>,
    pub group_revision: Option<u64>,
    pub profile_id: String,
    pub profile_revision: u64,
    pub identity_review_digest: String,
    pub instance_fingerprint: String,
    pub expanded_argv_digest: String,
    pub real_executable_path: PathBuf,
    pub real_executable_stamp: FileIdentityStamp,
    pub bridge_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperV2ProvisionRequest {
    pub target: HelperV2ScopeTarget,
    pub review_digest: String,
    pub consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperV2ActivateRequest {
    pub target: HelperV2ScopeTarget,
    pub route_spec_digest: String,
    pub provider_bridge_binding: ProviderBridgeBindingV2Dto,
    pub dns_strategy: DnsStrategyV2,
    pub consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperV2SessionHandle {
    pub slot: u64,
    pub generation: u64,
    pub lease_id: String,
    pub revision: u64,
}
