use crate::providers::models::{EngineId, ProfileSpec, Protocol, Security, Transport};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::ProfileMetadata;

pub const MAX_MANUAL_CONNECTION_BYTES: usize = 24 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManualVlessFlow {
    Vision,
}

impl ManualVlessFlow {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vision => "vision",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub enum ManualShadowsocksMethod {
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "chacha20-ietf-poly1305")]
    Chacha20IetfPoly1305,
}

impl ManualShadowsocksMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Chacha20IetfPoly1305 => "chacha20-ietf-poly1305",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManualFingerprint {
    Chrome,
    Firefox,
    Safari,
}

impl ManualFingerprint {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManualTransportInput {
    Tcp,
    Websocket {
        path: String,
        #[serde(default)]
        host: Option<String>,
    },
    Grpc {
        service_name: String,
    },
}

impl ManualTransportInput {
    pub fn transport(&self) -> Transport {
        match self {
            Self::Tcp => Transport::Tcp,
            Self::Websocket { .. } => Transport::Websocket,
            Self::Grpc { .. } => Transport::Grpc,
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManualSecurityInput {
    None,
    Tls {
        server_name: String,
        #[serde(default)]
        alpn: Option<Vec<String>>,
        #[serde(default)]
        fingerprint: Option<ManualFingerprint>,
    },
    Reality {
        server_name: String,
        public_key: String,
        #[serde(default)]
        short_id: String,
        fingerprint: ManualFingerprint,
    },
}

impl ManualSecurityInput {
    pub fn security(&self) -> Security {
        match self {
            Self::None => Security::None,
            Self::Tls { .. } => Security::Tls,
            Self::Reality { .. } => Security::Reality,
        }
    }
}

impl Drop for ManualSecurityInput {
    fn drop(&mut self) {
        if let Self::Reality {
            public_key,
            short_id,
            ..
        } = self
        {
            public_key.zeroize();
            short_id.zeroize();
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManualSshAuthInput {
    PrivateKey { path: String },
    Agent { socket: String, identity: String },
    Password { password: String },
}

impl Drop for ManualSshAuthInput {
    fn drop(&mut self) {
        match self {
            Self::PrivateKey { path } => path.zeroize(),
            Self::Agent { socket, identity } => {
                socket.zeroize();
                identity.zeroize();
            }
            Self::Password { password } => password.zeroize(),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManualAuthInput {
    None,
    Password {
        username: String,
        password: String,
    },
    Ssh {
        username: String,
        host_key: String,
        authentication: ManualSshAuthInput,
    },
    Vmess {
        uuid: String,
    },
    Vless {
        uuid: String,
        #[serde(default)]
        flow: Option<ManualVlessFlow>,
        #[serde(default)]
        encryption: Option<String>,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        method: ManualShadowsocksMethod,
        password: String,
    },
}

impl Drop for ManualAuthInput {
    fn drop(&mut self) {
        match self {
            Self::None => (),
            Self::Password { username, password } => {
                username.zeroize();
                password.zeroize();
            }
            Self::Ssh {
                username, host_key, ..
            } => {
                username.zeroize();
                host_key.zeroize();
            }
            Self::Vmess { uuid } => uuid.zeroize(),
            Self::Vless {
                uuid, encryption, ..
            } => {
                uuid.zeroize();
                if let Some(encryption) = encryption {
                    encryption.zeroize();
                }
            }
            Self::Trojan { password } | Self::Shadowsocks { password, .. } => password.zeroize(),
        }
    }
}

/// Bounded strict manual connection creation payload supplied via stdin.
/// Secrets are zeroized on drop and never printed by Debug.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualConnectionInput {
    pub schema_version: u8,
    pub label: String,
    pub engine: EngineId,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub transport: ManualTransportInput,
    pub security: ManualSecurityInput,
    pub auth: ManualAuthInput,
}

impl std::fmt::Debug for ManualConnectionInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManualConnectionInput")
            .field("schema_version", &self.schema_version)
            .field("engine", &self.engine)
            .field("protocol", &self.protocol)
            .field("port", &self.port)
            .field("auth", &"[REDACTED]")
            .finish()
    }
}

/// Sanitized preview of a manually configured connection. Secrets are excluded.
#[derive(Debug, Serialize)]
pub struct ManualConnectionPreview {
    pub schema_version: u8,
    pub spec: ProfileSpec,
    pub has_credential: bool,
    pub vless_encryption: bool,
    pub existing_profiles: usize,
    pub similar_existing: usize,
    pub review_token: String,
    pub writes_performed: bool,
    pub runtime_ready: bool,
}

/// Sanitized creation receipt. Does not claim runtime readiness or routing.
#[derive(Debug, Serialize)]
pub struct ManualConnectionReceipt {
    pub schema_version: u8,
    pub profile: ProfileMetadata,
    pub runtime_ready: bool,
}
