use super::{EngineId, Protocol};
use crate::providers::{actions::find_provider, errors::ProviderError};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProfileId(String);
impl ProfileId {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        if value.len() != 32
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProviderError::InvalidField("id"));
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Websocket,
    Grpc,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    None,
    Tls,
    Reality,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSpec {
    pub label: String,
    pub engine: EngineId,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub transport: Transport,
    pub security: Security,
}
impl ProfileSpec {
    /// Fields to which the existing credential is bound.
    pub(crate) fn same_endpoint(&self, other: &Self) -> bool {
        self.engine == other.engine
            && self.protocol == other.protocol
            && self.host == other.host
            && self.port == other.port
            && self.transport == other.transport
            && self.security == other.security
    }
    /// Structural metadata only; protocol-specific credentials, WS/gRPC/REALITY
    /// settings and validation belong to the concrete adapter. Never a ready signal.
    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.label.trim().is_empty()
            || self.label.len() > 160
            || self.label.chars().any(char::is_control)
        {
            return Err(ProviderError::InvalidField("label"));
        }
        let hostname = !self.host.is_empty()
            && self.host.len() <= 253
            && self
                .host
                .strip_suffix('.')
                .unwrap_or(&self.host)
                .split('.')
                .all(|part| {
                    !part.is_empty()
                        && part.len() <= 63
                        && !part.starts_with('-')
                        && !part.ends_with('-')
                        && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                });
        if self.host.parse::<IpAddr>().is_err() && !hostname {
            return Err(ProviderError::InvalidField("host"));
        }
        if self.port == 0 {
            return Err(ProviderError::InvalidField("port"));
        }
        let provider =
            find_provider(self.engine, self.protocol).ok_or(ProviderError::UnsupportedProvider)?;
        if provider.priority != super::Priority::Baseline {
            return Err(ProviderError::UnsupportedProvider);
        }
        if matches!(
            self.protocol,
            Protocol::Socks5 | Protocol::Http | Protocol::Https | Protocol::Ssh
        ) && (self.transport != Transport::Tcp
            || self.security
                != if self.protocol == Protocol::Https {
                    Security::Tls
                } else {
                    Security::None
                })
        {
            return Err(ProviderError::InvalidField("transport_security"));
        }
        if self.security == Security::Reality && self.protocol != Protocol::Vless {
            return Err(ProviderError::InvalidField("security"));
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub id: ProfileId,
    pub revision: u64,
    pub spec: ProfileSpec,
    pub has_credential: bool,
}
