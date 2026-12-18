use crate::{
    contracts::BackendError,
    models::{RouteSpec, SelectedProviderPlan},
};
use ring::digest::{SHA256, digest};
use roxiproxy_core::providers::models::{
    EngineId, FileIdentityStamp, InvocationKind, ProfileId, ProxyOverlayScheme, ProxyOverlaySpec,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt, path::PathBuf};

pub const LAUNCH_ADMISSION_VERSION: u16 = 1;
pub const CONFINED_EXEC_GATE_VERSION: u16 = 1;

fn valid_bridge_generation(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderBridgeBinding {
    pub profile_id: ProfileId,
    pub profile_revision: u64,
    pub engine_id: EngineId,
    pub bridge_generation: String,
    pub route_plan: SelectedProviderPlan,
    pub proxy_overlay: Option<ProxyOverlaySpec>,
}

impl ProviderBridgeBinding {
    pub fn validate(&self) -> Result<(), BackendError> {
        if self.profile_revision == 0 || !valid_bridge_generation(&self.bridge_generation) {
            return Err(BackendError);
        }
        self.route_plan.validate()?;
        if let Some(ref overlay) = self.proxy_overlay {
            overlay.validate().map_err(|_| BackendError)?;
            if overlay.scheme == ProxyOverlayScheme::Direct {
                return Err(BackendError);
            }
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String, BackendError> {
        self.validate()?;
        #[derive(Serialize)]
        struct CanonicalOverlay<'a> {
            scheme: &'static str,
            loopback_port: Option<u16>,
            no_proxy: Option<&'a str>,
            apply_chromium_flags: bool,
            disable_quic: bool,
            explicit_direct_flag: bool,
        }
        #[derive(Serialize)]
        struct Canonical<'a> {
            profile_id: &'a str,
            profile_revision: u64,
            engine_id: EngineId,
            bridge_generation: &'a str,
            route_plan: &'a SelectedProviderPlan,
            proxy_overlay: Option<CanonicalOverlay<'a>>,
        }
        let canonical = Canonical {
            profile_id: self.profile_id.as_str(),
            profile_revision: self.profile_revision,
            engine_id: self.engine_id,
            bridge_generation: &self.bridge_generation,
            route_plan: &self.route_plan,
            proxy_overlay: self.proxy_overlay.as_ref().map(|o| CanonicalOverlay {
                scheme: o.scheme.as_str(),
                loopback_port: o.loopback_port,
                no_proxy: o.no_proxy.as_deref(),
                apply_chromium_flags: o.apply_chromium_flags,
                disable_quic: o.disable_quic,
                explicit_direct_flag: o.explicit_direct_flag,
            }),
        };
        let bytes = serde_json::to_vec(&canonical).map_err(|_| BackendError)?;
        Ok(hex::encode(digest(&SHA256, &bytes).as_ref()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeAttestationReceipt {
    pub profile_id: String,
    pub profile_revision: u64,
    pub bridge_generation: String,
    pub bridge_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchAdmissionRecord {
    pub version: u16,
    pub route_spec: RouteSpec,
    pub daemon_incarnation_id_hex: String,
    pub daemon_pid: u32,
    pub daemon_start_ticks: u64,
    pub daemon_executable_stamp: FileIdentityStamp,
    pub application_id: String,
    pub application_revision: u64,
    pub group_id: Option<String>,
    pub group_revision: Option<u64>,
    pub profile_id: String,
    pub profile_revision: u64,
    pub identity_review_digest: String,
    pub instance_fingerprint: String,
    pub expanded_argv_digest: String,
    pub invocation_kind: InvocationKind,
    pub real_executable_path: PathBuf,
    pub real_executable_stamp: FileIdentityStamp,
    pub bridge_generation: String,
    pub bridge_digest: String,
    pub egress_ifname: String,
    pub challenge_nonce_hex: String,
    pub proof_tag_hex: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfinedExecGatePayload {
    pub schema_version: u16,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub working_directory: Option<PathBuf>,
    pub real_executable_path: PathBuf,
    pub real_executable_stamp: FileIdentityStamp,
    pub launch_program_stamp: FileIdentityStamp,
    pub invocation_kind: InvocationKind,
    pub expected_owner_uid: u32,
}

impl fmt::Debug for ConfinedExecGatePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfinedExecGatePayload")
            .field("schema_version", &self.schema_version)
            .field("program", &self.program)
            .field("args_len", &self.args.len())
            .field("env_len", &self.env.len())
            .field("working_directory", &self.working_directory)
            .field("real_executable_path", &self.real_executable_path)
            .field("invocation_kind", &self.invocation_kind)
            .field("expected_owner_uid", &self.expected_owner_uid)
            .finish()
    }
}
