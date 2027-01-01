//! Opt-in IPC v2 protocol namespace for anchored network-helper sessions (`RP-06B.07`).
//!
//! IPC v1 (`NETWORK_HELPER_VERSION = 1`) remains read-only status with `Apply`/`Revoke`
//! permanently returning `MutationDisabled`. Mutating v2 methods are strictly gated by
//! explicit caller consent, single-use `DaemonIncarnationVerifier` HMAC proofs, and
//! capability-checked host enablement.
use roxiproxy_core::providers::models::FileIdentityStamp;
use serde::{Deserialize, Serialize};
use std::{fmt, net::IpAddr};

pub const NETWORK_HELPER_VERSION_V2: u16 = 2;
pub const MAX_TUN_BYPASS_IPS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunRouteModeV2 {
    Global,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WholeDeviceTunStatusV2Dto {
    pub active: bool,
    pub interface_up: bool,
    pub interface_name: String,
    pub profile_id: String,
    pub profile_revision: u64,
    pub loopback_port: Option<u16>,
    pub route_mode: TunRouteModeV2,
    pub udp_mode: String,
    pub bypass_count: u16,
    pub detail: String,
    /// Fail-closed kill switch rules are installed; traffic outside local networks and
    /// the recorded upstream server is unreachable until reconnect or explicit disconnect.
    #[serde(default)]
    pub kill_switch_armed: bool,
}

impl WholeDeviceTunStatusV2Dto {
    pub fn inactive(detail: impl Into<String>) -> Self {
        Self {
            active: false,
            interface_up: false,
            interface_name: String::new(),
            profile_id: String::new(),
            profile_revision: 0,
            loopback_port: None,
            route_mode: TunRouteModeV2::Global,
            udp_mode: "rejected_except_dns".to_owned(),
            bypass_count: 0,
            detail: detail.into(),
            kill_switch_armed: false,
        }
    }
}

pub fn is_valid_bypass_ip(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()
}

fn is_lower_hex(value: &str, exact_len: usize) -> bool {
    value.len() == exact_len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_sha256_hex(value: &str) -> bool {
    is_lower_hex(value, 64)
}

pub fn is_boot_id_hex(value: &str) -> bool {
    is_lower_hex(value, 32)
}

pub fn is_valid_lease_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub fn is_valid_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

/// Validates desktop application IDs such as `desktop:chatgpt.desktop`
/// without loosening `profile_id` / `group_id` checks.
pub fn is_valid_application_id(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b':'))
}

pub fn is_valid_ifname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value != "lo"
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsStrategyV2 {
    ProviderOnly,
    SplitByRule,
    BlockAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevokeReasonV2 {
    OperatorRequested,
    RevisionDrift,
    DaemonExited,
    PeerMigrated,
    UpstreamFailed,
    PolicyViolation,
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkHelperRefusalCode {
    VersionMismatch,
    InvalidRequest,
    MutationDisabled,
    ConsentRequired,
    IncarnationRejected,
    ExecutableRejected,
    RevisionStale,
    ScopeOccupied,
    AnchorInvalid,
    ForeignObjectConflict,
}

/// Sanitized single-use HMAC admission proof carried across IPC v2.
/// Never carries the verifier secret, proxy credentials, or raw environment values.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonAdmissionProofDto {
    pub incarnation_id_hex: String,
    pub challenge_nonce_hex: String,
    pub tag_hex: String,
    pub boot_id_hex: String,
    pub application_id: String,
    pub application_revision: u64,
    pub group_id: Option<String>,
    pub group_revision: Option<u64>,
    pub profile_id: String,
    pub profile_revision: u64,
    pub identity_review_digest: String,
    pub instance_fingerprint: String,
    pub expanded_argv_digest: String,
    pub real_executable_path: String,
    pub real_executable_stamp: FileIdentityStamp,
    pub bridge_digest: String,
}

impl fmt::Debug for DaemonAdmissionProofDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonAdmissionProofDto")
            .field("incarnation_id_hex", &self.incarnation_id_hex)
            .field("application_id", &self.application_id)
            .field("application_revision", &self.application_revision)
            .field("profile_id", &self.profile_id)
            .field("profile_revision", &self.profile_revision)
            .field("real_executable_path", &self.real_executable_path)
            .field("tag_redacted", &true)
            .finish()
    }
}

impl DaemonAdmissionProofDto {
    pub fn validate(&self) -> bool {
        is_sha256_hex(&self.incarnation_id_hex)
            && is_sha256_hex(&self.challenge_nonce_hex)
            && is_sha256_hex(&self.tag_hex)
            && is_boot_id_hex(&self.boot_id_hex)
            && is_valid_application_id(&self.application_id, 256)
            && self.application_revision > 0
            && self
                .group_id
                .as_deref()
                .is_none_or(|id| is_valid_identifier(id, 256))
            && self.group_id.is_some() == self.group_revision.is_some()
            && self.group_revision.is_none_or(|rev| rev > 0)
            && is_valid_identifier(&self.profile_id, 128)
            && self.profile_revision > 0
            && is_sha256_hex(&self.identity_review_digest)
            && is_sha256_hex(&self.instance_fingerprint)
            && is_sha256_hex(&self.expanded_argv_digest)
            && self.real_executable_path.starts_with('/')
            && !self.real_executable_path.contains('\0')
            && self.real_executable_path.len() <= 4096
            && is_sha256_hex(&self.bridge_digest)
    }
}

/// Sanitized provider bridge binding carried with `ActivateAnchoredRoute`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderBridgeBindingV2Dto {
    pub profile_id: String,
    pub profile_revision: u64,
    pub bridge_generation: String,
    pub egress_ifname: String,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub bridge_digest: String,
}

impl ProviderBridgeBindingV2Dto {
    pub fn validate(&self) -> bool {
        is_valid_identifier(&self.profile_id, 128)
            && self.profile_revision > 0
            && is_valid_lease_id(&self.bridge_generation)
            && is_valid_ifname(&self.egress_ifname)
            && (self.has_ipv4 || self.has_ipv6)
            && is_sha256_hex(&self.bridge_digest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkHelperRequestV2 {
    pub version: u16,
    pub id: u64,
    pub body: NetworkHelperMethodV2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkHelperMethodV2 {
    Status {},
    ProvisionAnchoredScope {
        slot: u64,
        generation: u64,
        review_digest: String,
        consent: bool,
        daemon_admission_proof: DaemonAdmissionProofDto,
        reviewed_executable_stamp: FileIdentityStamp,
        argv_digest: String,
    },
    ActivateAnchoredRoute {
        slot: u64,
        generation: u64,
        route_spec_digest: String,
        provider_bridge_binding: ProviderBridgeBindingV2Dto,
        dns_strategy: DnsStrategyV2,
        consent: bool,
        daemon_admission_proof: DaemonAdmissionProofDto,
    },
    VerifyLiveSession {
        slot: u64,
        generation: u64,
        lease_id: String,
        expected_revision: u64,
    },
    RevokeAnchoredRoute {
        slot: u64,
        generation: u64,
        lease_id: String,
        reason: RevokeReasonV2,
    },
    ReleaseAnchoredScope {
        slot: u64,
        generation: u64,
        lease_id: String,
    },
    WholeDeviceTunStatus {},
    StartWholeDeviceTun {
        profile_id: String,
        profile_revision: u64,
        loopback_port: u16,
        bypass_ips: Vec<IpAddr>,
        route_mode: TunRouteModeV2,
        consent: bool,
    },
    StopWholeDeviceTun {
        consent: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkHelperResponseV2 {
    pub version: u16,
    pub id: u64,
    pub reply: NetworkHelperReplyV2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkHelperReplyV2 {
    Status {
        routing_enabled: bool,
        mutation_supported: bool,
        ipc_version: u16,
        active_sessions: u32,
    },
    Quarantined {
        slot: u64,
        generation: u64,
        lease_id: String,
        revision: u64,
        review_digest: String,
    },
    Activated {
        slot: u64,
        generation: u64,
        lease_id: String,
        revision: u64,
        route_spec_digest: String,
        dns_strategy: DnsStrategyV2,
    },
    Verified {
        slot: u64,
        generation: u64,
        lease_id: String,
        revision: u64,
        egress_packets: u64,
        leak_packets: u64,
    },
    Revoked {
        slot: u64,
        generation: u64,
        lease_id: String,
        reason: RevokeReasonV2,
    },
    Released {
        slot: u64,
        generation: u64,
        lease_id: String,
    },
    WholeDeviceTunStatus(WholeDeviceTunStatusV2Dto),
    RecoveryRequired {
        slot: u64,
        generation: u64,
        lease_id: String,
        code: NetworkHelperRefusalCode,
        detail: String,
    },
    DegradedUnverified {
        slot: u64,
        generation: u64,
        lease_id: String,
        code: NetworkHelperRefusalCode,
        detail: String,
    },
    Refused {
        code: NetworkHelperRefusalCode,
        detail: String,
    },
}

impl NetworkHelperReplyV2 {
    pub fn refused(code: NetworkHelperRefusalCode, detail: impl Into<String>) -> Self {
        Self::Refused {
            code,
            detail: detail.into(),
        }
    }
}
