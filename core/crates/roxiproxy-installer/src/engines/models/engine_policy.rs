use crate::errors::InstallError;
use roxiproxy_release::models::{EngineKind, EngineTrust};
use semver::Version;

pub fn engine_policy(engine: EngineKind, version: &str) -> Result<EngineTrust, InstallError> {
    let parsed = Version::parse(version).map_err(|_| InstallError::InvalidPolicy)?;
    if version.len() > 80 || parsed.to_string() != version {
        return Err(InstallError::InvalidPolicy);
    }
    let public_key = hex::decode(
        option_env!("ROXIPROXY_ENGINE_PUBLIC_KEY").ok_or(InstallError::TrustNotConfigured)?,
    )
    .map_err(|_| InstallError::InvalidPolicy)?
    .try_into()
    .map_err(|_| InstallError::InvalidPolicy)?;
    Ok(EngineTrust {
        engine,
        version: parsed,
        public_key,
    })
}
