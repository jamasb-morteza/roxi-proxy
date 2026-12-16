use crate::engines::errors::SupervisorError;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use roxiproxy_core::providers::models::{
    Credential, Destination, EngineId, Profile, Protocol, Security, Transport,
    validate_vless_encryption,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Options {
    pub schema_version: u8,
    pub auth: Auth,
    pub transport: Wire,
    pub security: Protection,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Auth {
    Vmess {
        uuid: String,
    },
    Vless {
        uuid: String,
        flow: Option<Flow>,
        encryption: Option<String>,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        password: String,
        method: Cipher,
    },
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Flow {
    Vision,
}
#[derive(Clone, Copy, Deserialize)]
pub(super) enum Cipher {
    #[serde(rename = "aes-128-gcm")]
    Aes128,
    #[serde(rename = "aes-256-gcm")]
    Aes256,
    #[serde(rename = "chacha20-ietf-poly1305")]
    Chacha20,
}
impl Cipher {
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128 => "aes-128-gcm",
            Self::Aes256 => "aes-256-gcm",
            Self::Chacha20 => "chacha20-ietf-poly1305",
        }
    }
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Wire {
    Tcp,
    Websocket { path: String, host: Option<String> },
    Grpc { service_name: String },
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Protection {
    None,
    Tls {
        server_name: String,
        alpn: Option<Vec<String>>,
        fingerprint: Option<Fingerprint>,
    },
    Reality {
        server_name: String,
        public_key: String,
        short_id: String,
        fingerprint: Fingerprint,
    },
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Fingerprint {
    Chrome,
    Firefox,
    Safari,
}
impl Fingerprint {
    pub fn name(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
        }
    }
}
fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        && s != "00000000-0000-0000-0000-000000000000"
}
fn password(s: &str) -> bool {
    !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control)
}
fn name(s: &str) -> bool {
    Destination::new(s, 443).is_ok()
}
impl Options {
    pub fn parse(p: &Profile, c: &Credential) -> Result<Self, SupervisorError> {
        p.spec.validate().map_err(|_| SupervisorError::Invalid)?;
        if !p.has_credential || !matches!(p.spec.engine, EngineId::SingBox | EngineId::Xray) {
            return Err(SupervisorError::Invalid);
        }
        let o: Self = serde_json::from_slice(c.expose()).map_err(|_| SupervisorError::Invalid)?;
        if !matches!(o.schema_version, 1 | 2) {
            return Err(SupervisorError::Invalid);
        }
        let version_two_fields = matches!(
            &o.auth,
            Auth::Vless {
                encryption: Some(_),
                ..
            }
        ) || matches!(
            &o.security,
            Protection::Tls {
                fingerprint: Some(_),
                ..
            }
        );
        if o.schema_version == 1 && version_two_fields {
            return Err(SupervisorError::Invalid);
        }
        let auth = match &o.auth {
            Auth::Vmess { uuid: s } => p.spec.protocol == Protocol::Vmess && uuid(s),
            Auth::Vless {
                uuid: s,
                flow,
                encryption,
            } => {
                p.spec.protocol == Protocol::Vless
                    && uuid(s)
                    && encryption.as_ref().is_none_or(|value| {
                        p.spec.engine == EngineId::Xray && validate_vless_encryption(value).is_ok()
                    })
                    && (flow.is_none()
                        || encryption.is_some()
                        || p.spec.transport == Transport::Tcp && p.spec.security != Security::None)
            }
            Auth::Trojan { password: s } => p.spec.protocol == Protocol::Trojan && password(s),
            Auth::Shadowsocks { password: s, .. } => {
                p.spec.protocol == Protocol::Shadowsocks
                    && password(s)
                    && p.spec.transport == Transport::Tcp
                    && p.spec.security == Security::None
            }
        };
        let wire = match &o.transport {
            Wire::Tcp => p.spec.transport == Transport::Tcp,
            Wire::Websocket { path, host } => {
                p.spec.transport == Transport::Websocket
                    && path.starts_with('/')
                    && path.len() <= 1024
                    && !path.chars().any(|c| c.is_control() || c.is_whitespace())
                    && host.as_ref().is_none_or(|s| name(s))
            }
            Wire::Grpc { service_name } => {
                p.spec.transport == Transport::Grpc
                    && !service_name.is_empty()
                    && service_name.len() <= 128
                    && service_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
            }
        };
        let security = match &o.security {
            Protection::None => {
                p.spec.security == Security::None
                    && (!matches!(p.spec.protocol, Protocol::Vless | Protocol::Trojan)
                        || matches!(
                            &o.auth,
                            Auth::Vless {
                                encryption: Some(_),
                                ..
                            }
                        )
                        || p.spec
                            .host
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| ip.is_loopback()))
            }
            Protection::Tls {
                server_name, alpn, ..
            } => {
                p.spec.security == Security::Tls
                    && name(server_name)
                    && alpn.as_ref().is_none_or(|a| {
                        !a.is_empty()
                            && a.len() <= 2
                            && a.iter().all(|s| matches!(s.as_str(), "h2" | "http/1.1"))
                    })
            }
            Protection::Reality {
                server_name,
                public_key,
                short_id,
                ..
            } => {
                p.spec.security == Security::Reality
                    && p.spec.protocol == Protocol::Vless
                    && p.spec.transport == Transport::Tcp
                    && name(server_name)
                    && public_key.len() == 43
                    && URL_SAFE_NO_PAD
                        .decode(public_key)
                        .is_ok_and(|b| b.len() == 32 && b.iter().any(|v| *v != 0))
                    && short_id.len() <= 16
                    && short_id.len().is_multiple_of(2)
                    && short_id.bytes().all(|b| b.is_ascii_hexdigit())
            }
        };
        if !auth || !wire || !security {
            return Err(SupervisorError::Invalid);
        }
        Ok(o)
    }
}
impl Drop for Auth {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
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
