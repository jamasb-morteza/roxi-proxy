use crate::providers::{errors::ProviderError, models::Credential};
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

/// Encrypted vault bytes use a strict JSON object for native proxy auth.
/// The decoded values are zeroized on drop and never implement Debug or Serialize.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Password {
    pub username: String,
    pub password: String,
}
impl Drop for Password {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}
pub(super) fn parse(credential: Option<&Credential>) -> Result<Option<Password>, ProviderError> {
    let Some(credential) = credential else {
        return Ok(None);
    };
    let p: Password = serde_json::from_slice(credential.expose())
        .map_err(|_| ProviderError::InvalidField("proxy_credential"))?;
    if p.username.is_empty()
        || p.username.len() > 255
        || p.password.is_empty()
        || p.password.len() > 255
        || p.username
            .chars()
            .chain(p.password.chars())
            .any(char::is_control)
    {
        return Err(ProviderError::InvalidField("proxy_credential"));
    }
    Ok(Some(p))
}
pub(super) fn basic(p: &Password) -> Result<Zeroizing<String>, ProviderError> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    if p.username.contains(':') {
        return Err(ProviderError::InvalidField("proxy_credential"));
    }
    let mut raw = Zeroizing::new(String::with_capacity(
        p.username.len() + p.password.len() + 1,
    ));
    raw.push_str(&p.username);
    raw.push(':');
    raw.push_str(&p.password);
    Ok(Zeroizing::new(STANDARD.encode(raw.as_bytes())))
}
