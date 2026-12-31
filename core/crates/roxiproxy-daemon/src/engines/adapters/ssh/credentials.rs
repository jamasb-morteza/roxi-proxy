use crate::engines::errors::SupervisorError;
use base64::{Engine, engine::general_purpose::STANDARD};
use roxiproxy_core::providers::models::{Credential, SshHostKeyAlgorithm, validate_ssh_host_key};
use serde::Deserialize;
use std::path::PathBuf;
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SshCredential {
    pub username: String,
    pub host_key: String,
    pub authentication: Authentication,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Authentication {
    PrivateKey { path: PathBuf },
    Agent { socket: PathBuf, identity: String },
    Password { password: String },
}
impl Drop for Authentication {
    fn drop(&mut self) {
        if let Self::Password { password } = self {
            password.zeroize();
        }
    }
}
pub(super) fn public_key(key: &str) -> Result<(), SupervisorError> {
    let encoded = key
        .strip_prefix("ssh-ed25519 ")
        .ok_or(SupervisorError::Invalid)?;
    if encoded.len() > 100 {
        return Err(SupervisorError::Invalid);
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| SupervisorError::Invalid)?;
    if bytes.len() != 51
        || &bytes[..19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
        || STANDARD.encode(&bytes) != encoded
    {
        return Err(SupervisorError::Invalid);
    }
    Ok(())
}
impl SshCredential {
    pub fn parse(secret: &Credential) -> Result<Self, SupervisorError> {
        let value: Self =
            serde_json::from_slice(secret.expose()).map_err(|_| SupervisorError::Invalid)?;
        if value.username.is_empty()
            || value.username.len() > 64
            || value.username.starts_with('-')
            || !value
                .username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(SupervisorError::Invalid);
        }
        validate_ssh_host_key(&value.host_key, "ssh_host_key")
            .map_err(|_| SupervisorError::Invalid)?;
        value.validate_auth()?;
        Ok(value)
    }
    pub fn host_key_algorithm(&self) -> Result<SshHostKeyAlgorithm, SupervisorError> {
        validate_ssh_host_key(&self.host_key, "ssh_host_key").map_err(|_| SupervisorError::Invalid)
    }
    pub fn validate_auth(&self) -> Result<(), SupervisorError> {
        match &self.authentication {
            Authentication::PrivateKey { path } => super::trusted_files::private_key(path),
            Authentication::Agent { socket, identity } => {
                public_key(identity)?;
                super::trusted_files::agent_socket(socket)
            }
            Authentication::Password { password } => {
                if password.is_empty()
                    || password.len() > 255
                    || password.chars().any(char::is_control)
                {
                    return Err(SupervisorError::Invalid);
                }
                Ok(())
            }
        }
    }
}
