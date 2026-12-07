use super::{options::Options, sing_box, xray};
use crate::engines::{errors::SupervisorError, models::LaunchSpec};
use roxiproxy_core::providers::models::{Credential, EngineId, Profile};
use roxiproxy_release::models::EngineKind;
use std::{
    ffi::OsString, fs::OpenOptions, net::SocketAddr, os::unix::fs::OpenOptionsExt, path::Path,
    time::Duration,
};

pub struct ExternalLaunch {
    profile: Profile,
    credential: Credential,
    retries: u8,
}
impl ExternalLaunch {
    pub fn new(
        profile: Profile,
        credential: Credential,
        retries: u8,
    ) -> Result<Self, SupervisorError> {
        if retries > 3 || profile.revision == 0 {
            return Err(SupervisorError::Invalid);
        }
        Options::parse(&profile, &credential)?;
        Ok(Self {
            profile,
            credential,
            retries,
        })
    }
    pub fn kind(&self) -> EngineKind {
        match self.profile.spec.engine {
            EngineId::SingBox => EngineKind::SingBox,
            EngineId::Xray => EngineKind::Xray,
            _ => unreachable!(),
        }
    }
}
impl LaunchSpec for ExternalLaunch {
    fn profile_binding(&self) -> Option<crate::engines::models::ProfileBinding> {
        Some(crate::engines::models::ProfileBinding::from_profile(
            &self.profile,
        ))
    }
    fn args(&self, endpoint: SocketAddr, dir: &Path) -> Result<Vec<OsString>, SupervisorError> {
        if endpoint.ip() != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            || endpoint.port() == 0
        {
            return Err(SupervisorError::Invalid);
        }
        let options = Options::parse(&self.profile, &self.credential)?;
        let mut config = match self.kind() {
            EngineKind::SingBox => sing_box::config(&self.profile, &options, endpoint),
            EngineKind::Xray => xray::config(&self.profile, &options, endpoint),
        };
        let path = dir.join("config.json");
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| SupervisorError::Runtime)?;
        let result = serde_json::to_writer(file, &config);
        wipe_values(&mut config);
        result.map_err(|_| SupervisorError::Runtime)?;
        Ok(vec!["run".into(), "-c".into(), path.into_os_string()])
    }
    fn endpoint_verified(&self, dir: &Path) -> Result<(), SupervisorError> {
        std::fs::remove_file(dir.join("config.json")).map_err(|_| SupervisorError::Runtime)
    }
    fn startup_timeout(&self) -> Duration {
        Duration::from_secs(8)
    }
    fn restart_limit(&self) -> u8 {
        self.retries
    }
}

fn wipe_values(value: &mut serde_json::Value) {
    use zeroize::Zeroize;
    match value {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(a) => a.iter_mut().for_each(wipe_values),
        serde_json::Value::Object(o) => o.values_mut().for_each(wipe_values),
        _ => (),
    }
}
