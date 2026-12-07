use crate::errors::InstallError;
use roxiproxy_release::models::TrustPolicy;
use url::Url;

/// Immutable build-time trust policy; there is no runtime key or URL override in the bootstrap CLI.
pub struct BootstrapPolicy {
    pub trust: TrustPolicy,
    pub download_base: Option<Url>,
}
impl BootstrapPolicy {
    pub fn from_pins(key: &str, version: &str, base: Option<&str>) -> Result<Self, InstallError> {
        let public_key = hex::decode(key)
            .map_err(|_| InstallError::InvalidPolicy)?
            .try_into()
            .map_err(|_| InstallError::InvalidPolicy)?;
        let expected_version =
            semver::Version::parse(version).map_err(|_| InstallError::InvalidPolicy)?;
        let download_base = base
            .map(|value| {
                let url = Url::parse(value).map_err(|_| InstallError::InvalidPolicy)?;
                if url.scheme() != "https"
                    || url.host_str().is_none()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.query().is_some()
                    || url.fragment().is_some()
                    || !url.path().ends_with('/')
                {
                    return Err(InstallError::InvalidPolicy);
                }
                Ok(url)
            })
            .transpose()?;
        Ok(Self {
            trust: TrustPolicy {
                public_key,
                expected_version,
                expected_target: "linux-x86_64".into(),
                ipc_min: 1,
                ipc_max: 2,
            },
            download_base,
        })
    }
    pub fn compiled() -> Result<Self, InstallError> {
        Self::from_pins(
            option_env!("ROXIPROXY_RELEASE_PUBLIC_KEY").ok_or(InstallError::TrustNotConfigured)?,
            option_env!("ROXIPROXY_RELEASE_VERSION").ok_or(InstallError::TrustNotConfigured)?,
            option_env!("ROXIPROXY_RELEASE_HTTPS_BASE"),
        )
    }
}
