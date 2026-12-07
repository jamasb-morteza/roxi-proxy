use crate::providers::errors::ProviderError;
use std::net::IpAddr;

/// A destination is transmitted to the proxy, not resolved by the local client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    host: String,
    port: u16,
}
impl Destination {
    pub fn new(host: &str, port: u16) -> Result<Self, ProviderError> {
        let valid = !host.is_empty()
            && host.len() <= 253
            && host
                .strip_suffix('.')
                .unwrap_or(host)
                .split('.')
                .all(|part| {
                    !part.is_empty()
                        && part.len() <= 63
                        && !part.starts_with('-')
                        && !part.ends_with('-')
                        && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
        if port == 0 || (host.parse::<IpAddr>().is_err() && !valid) {
            return Err(ProviderError::InvalidField("destination"));
        }
        Ok(Self {
            host: host.into(),
            port,
        })
    }
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn authority(&self) -> String {
        if self.host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}
