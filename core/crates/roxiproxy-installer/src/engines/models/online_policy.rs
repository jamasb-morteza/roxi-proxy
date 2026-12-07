use crate::errors::InstallError;
use roxiproxy_release::models::EngineTrust;
use url::Url;
pub fn engine_download_url(base: &str, trust: &EngineTrust) -> Result<Url, InstallError> {
    let base = Url::parse(base).map_err(|_| InstallError::InvalidPolicy)?;
    if base.scheme() != "https"
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
        || !base.path().ends_with('/')
    {
        return Err(InstallError::InvalidPolicy);
    }
    let version = trust.version.to_string();
    if version.len() > 80 {
        return Err(InstallError::InvalidPolicy);
    }
    base.join(&format!("{}/{}/", trust.engine.name(), version))
        .map_err(|_| InstallError::InvalidPolicy)
}
pub fn compiled_engine_url(trust: &EngineTrust) -> Result<Url, InstallError> {
    engine_download_url(
        option_env!("ROXIPROXY_ENGINE_HTTPS_BASE").ok_or(InstallError::PayloadUnavailable)?,
        trust,
    )
}
