use crate::engines::errors::SupervisorError;
use roxiproxy_core::providers::models::EngineId;
use std::{ffi::OsString, net::SocketAddr, path::Path, time::Duration};

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InstanceId(String);
impl InstanceId {
    pub fn parse(id: &str) -> Result<Self, SupervisorError> {
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(SupervisorError::Invalid);
        }
        Ok(Self(id.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceState {
    Starting,
    EndpointVerified,
    RestartWaiting,
    Failed,
    Stopping,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceSnapshot {
    pub id: InstanceId,
    pub incarnation: InstanceId,
    pub profile: Option<super::ProfileBinding>,
    pub engine: EngineId,
    pub version: String,
    pub state: InstanceState,
    pub pid: Option<u32>,
    pub endpoint: Option<SocketAddr>,
    pub restarts: u8,
}
/// Internal adapter-generated launch plan, never deserialized from IPC.
/// Implementations must run in foreground, bind only the supplied loopback
/// endpoint, not spawn children and avoid putting credentials in argv.
pub trait LaunchSpec: Send + Sync {
    fn profile_binding(&self) -> Option<super::ProfileBinding> {
        None
    }
    fn args(
        &self,
        endpoint: SocketAddr,
        private_dir: &Path,
    ) -> Result<Vec<OsString>, SupervisorError>;
    /// Optional per-attempt environment overrides prepared inside `private_dir`.
    /// Must never carry plaintext passwords directly in environment variables.
    fn child_env(
        &self,
        _wrapper: &Path,
        _private_dir: &Path,
    ) -> Result<Vec<(OsString, OsString)>, SupervisorError> {
        Ok(Vec::new())
    }
    fn endpoint_verified(&self, _private_dir: &Path) -> Result<(), SupervisorError> {
        Ok(())
    }
    fn startup_timeout(&self) -> Duration {
        Duration::from_secs(3)
    }
    fn restart_limit(&self) -> u8 {
        0
    }
}
