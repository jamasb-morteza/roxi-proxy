use crate::providers::{
    dto::{
        ManualAuthInput, ManualConnectionInput, ManualSecurityInput, ManualSshAuthInput,
        ManualTransportInput,
    },
    errors::ProviderError,
    models::{
        Credential, Destination, EngineId, ProfileSpec, Protocol, Security, Transport,
        validate_vless_encryption,
    },
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    path::{Component, Path},
};
use zeroize::{Zeroize, Zeroizing};

/// Validated domain representation of a manually configured connection ready for
/// encrypted vault persistence. Never serializes directly or prints secrets.
pub struct ManualConnection {
    pub spec: ProfileSpec,
    pub credential: Option<Credential>,
    pub vless_encryption: bool,
}

impl std::fmt::Debug for ManualConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManualConnection")
            .field("spec", &self.spec)
            .field("has_credential", &self.credential.is_some())
            .field("vless_encryption", &self.vless_encryption)
            .finish()
    }
}

impl ManualConnection {
    pub fn from_input(input: ManualConnectionInput) -> Result<Self, ProviderError> {
        if input.schema_version != 1 {
            return Err(ProviderError::InvalidField("schema_version"));
        }

        let transport = input.transport.transport();
        let security = input.security.security();
        let spec = ProfileSpec {
            label: input.label.trim().to_owned(),
            engine: input.engine,
            protocol: input.protocol,
            host: input.host.trim().to_owned(),
            port: input.port,
            transport,
            security,
        };
        spec.validate()?;

        match spec.engine {
            EngineId::Native => build_native(spec, &input.transport, &input.security, &input.auth),
            EngineId::OpenSsh => {
                build_openssh(spec, &input.transport, &input.security, &input.auth)
            }
            EngineId::SingBox | EngineId::Xray => {
                build_external(spec, &input.transport, &input.security, &input.auth)
            }
            _ => Err(ProviderError::UnsupportedProvider),
        }
    }
}

fn build_native(
    spec: ProfileSpec,
    transport: &ManualTransportInput,
    security: &ManualSecurityInput,
    auth: &ManualAuthInput,
) -> Result<ManualConnection, ProviderError> {
    if !matches!(transport, ManualTransportInput::Tcp) {
        return Err(ProviderError::InvalidField("transport"));
    }
    match (spec.protocol, security) {
        (Protocol::Socks5 | Protocol::Http, ManualSecurityInput::None) => (),
        (
            Protocol::Https,
            ManualSecurityInput::Tls {
                server_name,
                alpn,
                fingerprint,
            },
        ) => {
            let server_name = server_name.trim();
            if !valid_server_name(server_name) || alpn.is_some() || fingerprint.is_some() {
                return Err(ProviderError::InvalidField("security"));
            }
            if !server_name.eq_ignore_ascii_case(&spec.host) {
                return Err(ProviderError::InvalidField("server_name"));
            }
        }
        _ => return Err(ProviderError::InvalidField("security")),
    }

    let credential = match auth {
        ManualAuthInput::None => None,
        ManualAuthInput::Password { username, password } => {
            if username.is_empty()
                || username.len() > 255
                || password.is_empty()
                || password.len() > 255
                || username
                    .chars()
                    .chain(password.chars())
                    .any(char::is_control)
            {
                return Err(ProviderError::InvalidField("proxy_credential"));
            }
            if matches!(spec.protocol, Protocol::Http | Protocol::Https) && username.contains(':') {
                return Err(ProviderError::InvalidField("proxy_credential"));
            }
            Some(encode_secret_json(json!({
                "username": username,
                "password": password,
            }))?)
        }
        _ => return Err(ProviderError::InvalidField("auth")),
    };

    Ok(ManualConnection {
        spec,
        credential,
        vless_encryption: false,
    })
}

fn build_openssh(
    spec: ProfileSpec,
    transport: &ManualTransportInput,
    security: &ManualSecurityInput,
    auth: &ManualAuthInput,
) -> Result<ManualConnection, ProviderError> {
    if spec.protocol != Protocol::Ssh {
        return Err(ProviderError::UnsupportedProvider);
    }
    if !matches!(transport, ManualTransportInput::Tcp) {
        return Err(ProviderError::InvalidField("transport"));
    }
    if !matches!(security, ManualSecurityInput::None) {
        return Err(ProviderError::InvalidField("security"));
    }

    let ManualAuthInput::Ssh {
        username,
        host_key,
        authentication,
    } = auth
    else {
        return Err(ProviderError::InvalidField("auth"));
    };

    if username.is_empty()
        || username.len() > 64
        || username.starts_with('-')
        || !username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(ProviderError::InvalidField("ssh_username"));
    }
    let normalized_host_key = crate::providers::models::normalize_ssh_host_key(host_key);
    crate::providers::models::validate_ssh_host_key(&normalized_host_key, "ssh_host_key")?;

    let auth_json = match authentication {
        ManualSshAuthInput::PrivateKey { path } => {
            if !valid_safe_absolute_path(path) {
                return Err(ProviderError::InvalidField("ssh_private_key"));
            }
            json!({ "kind": "private_key", "path": path })
        }
        ManualSshAuthInput::Agent { socket, identity } => {
            if !valid_safe_absolute_path(socket) {
                return Err(ProviderError::InvalidField("ssh_agent_socket"));
            }
            validate_ed25519_public_key(identity, "ssh_agent_identity")?;
            json!({ "kind": "agent", "socket": socket, "identity": identity })
        }
        ManualSshAuthInput::Password { password } => {
            if password.is_empty() || password.len() > 255 || password.chars().any(char::is_control)
            {
                return Err(ProviderError::InvalidField("ssh_password"));
            }
            json!({ "kind": "password", "password": password })
        }
    };

    let credential = encode_secret_json(json!({
        "username": username,
        "host_key": normalized_host_key,
        "authentication": auth_json,
    }))?;

    Ok(ManualConnection {
        spec,
        credential: Some(credential),
        vless_encryption: false,
    })
}

fn build_external(
    spec: ProfileSpec,
    transport: &ManualTransportInput,
    security: &ManualSecurityInput,
    auth: &ManualAuthInput,
) -> Result<ManualConnection, ProviderError> {
    let mut vless_encryption = false;
    let mut requires_schema_v2 = false;

    let auth_json = match (spec.protocol, auth) {
        (Protocol::Vmess, ManualAuthInput::Vmess { uuid }) => {
            if !valid_uuid(uuid) {
                return Err(ProviderError::InvalidField("vmess_uuid"));
            }
            json!({ "kind": "vmess", "uuid": uuid })
        }
        (
            Protocol::Vless,
            ManualAuthInput::Vless {
                uuid,
                flow,
                encryption,
            },
        ) => {
            if !valid_uuid(uuid) {
                return Err(ProviderError::InvalidField("vless_uuid"));
            }
            let normalized_encryption = encryption
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty() && *value != "none");
            if let Some(value) = normalized_encryption {
                if spec.engine != EngineId::Xray {
                    return Err(ProviderError::InvalidField("vless_encryption"));
                }
                validate_vless_encryption(value)?;
                vless_encryption = true;
                requires_schema_v2 = true;
            }
            if flow.is_some()
                && !vless_encryption
                && (spec.transport != Transport::Tcp || spec.security == Security::None)
            {
                return Err(ProviderError::InvalidField("vless_flow"));
            }
            let mut object = json!({
                "kind": "vless",
                "uuid": uuid,
            });
            if let Some(flow) = flow {
                object["flow"] = json!(flow.as_str());
            }
            if let Some(value) = normalized_encryption {
                object["encryption"] = json!(value);
            }
            object
        }
        (Protocol::Trojan, ManualAuthInput::Trojan { password }) => {
            if !valid_password(password) {
                return Err(ProviderError::InvalidField("trojan_password"));
            }
            json!({ "kind": "trojan", "password": password })
        }
        (Protocol::Shadowsocks, ManualAuthInput::Shadowsocks { method, password }) => {
            if !valid_password(password) {
                return Err(ProviderError::InvalidField("shadowsocks_password"));
            }
            if spec.transport != Transport::Tcp || spec.security != Security::None {
                return Err(ProviderError::InvalidField("transport_security"));
            }
            json!({
                "kind": "shadowsocks",
                "method": method.as_str(),
                "password": password,
            })
        }
        _ => return Err(ProviderError::InvalidField("auth")),
    };

    let transport_json = match transport {
        ManualTransportInput::Tcp => json!({ "kind": "tcp" }),
        ManualTransportInput::Websocket { path, host } => {
            if !path.starts_with('/')
                || path.len() > 1024
                || path.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(ProviderError::InvalidField("websocket_path"));
            }
            let host = host
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            if host.is_some_and(|value| !valid_server_name(value)) {
                return Err(ProviderError::InvalidField("websocket_host"));
            }
            json!({
                "kind": "websocket",
                "path": path,
                "host": host,
            })
        }
        ManualTransportInput::Grpc { service_name } => {
            if service_name.is_empty()
                || service_name.len() > 128
                || !service_name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte))
            {
                return Err(ProviderError::InvalidField("grpc_service_name"));
            }
            json!({
                "kind": "grpc",
                "service_name": service_name,
            })
        }
    };

    let security_json = match security {
        ManualSecurityInput::None => {
            if matches!(spec.protocol, Protocol::Vless | Protocol::Trojan)
                && !vless_encryption
                && spec
                    .host
                    .parse::<IpAddr>()
                    .map_or(true, |ip| !ip.is_loopback())
            {
                return Err(ProviderError::InvalidField("security"));
            }
            json!({ "kind": "none" })
        }
        ManualSecurityInput::Tls {
            server_name,
            alpn,
            fingerprint,
        } => {
            let server_name = server_name.trim();
            if !valid_server_name(server_name) {
                return Err(ProviderError::InvalidField("server_name"));
            }
            if alpn.as_ref().is_some_and(|values| {
                values.is_empty()
                    || values.len() > 2
                    || values
                        .iter()
                        .any(|value| !matches!(value.as_str(), "h2" | "http/1.1"))
            }) {
                return Err(ProviderError::InvalidField("alpn"));
            }
            if fingerprint.is_some() {
                requires_schema_v2 = true;
            }
            let mut object = json!({
                "kind": "tls",
                "server_name": server_name,
                "alpn": alpn,
            });
            if let Some(fingerprint) = fingerprint {
                object["fingerprint"] = json!(fingerprint.as_str());
            }
            object
        }
        ManualSecurityInput::Reality {
            server_name,
            public_key,
            short_id,
            fingerprint,
        } => {
            if spec.protocol != Protocol::Vless || spec.transport != Transport::Tcp {
                return Err(ProviderError::InvalidField("security"));
            }
            let server_name = server_name.trim();
            if !valid_server_name(server_name) {
                return Err(ProviderError::InvalidField("server_name"));
            }
            if public_key.len() != 43
                || !URL_SAFE_NO_PAD
                    .decode(public_key)
                    .is_ok_and(|bytes| bytes.len() == 32 && bytes.iter().any(|b| *b != 0))
            {
                return Err(ProviderError::InvalidField("reality_public_key"));
            }
            if short_id.len() > 16
                || !short_id.len().is_multiple_of(2)
                || !short_id.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(ProviderError::InvalidField("reality_short_id"));
            }
            json!({
                "kind": "reality",
                "server_name": server_name,
                "public_key": public_key,
                "short_id": short_id,
                "fingerprint": fingerprint.as_str(),
            })
        }
    };

    let schema_version: u8 = if requires_schema_v2 { 2 } else { 1 };
    let credential = encode_secret_json(json!({
        "schema_version": schema_version,
        "auth": auth_json,
        "transport": transport_json,
        "security": security_json,
    }))?;

    Ok(ManualConnection {
        spec,
        credential: Some(credential),
        vless_encryption,
    })
}

fn encode_secret_json(mut value: Value) -> Result<Credential, ProviderError> {
    let serialized = serde_json::to_vec(&value);
    wipe_json(&mut value);
    let mut bytes = Zeroizing::new(serialized.map_err(|_| ProviderError::Credential)?);
    Credential::new(std::mem::take(&mut *bytes))
}

fn wipe_json(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe_json),
        Value::Object(map) => map.values_mut().for_each(wipe_json),
        _ => (),
    }
}

fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
        && value != "00000000-0000-0000-0000-000000000000"
}

fn valid_password(value: &str) -> bool {
    !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
}

fn valid_server_name(value: &str) -> bool {
    Destination::new(value, 443).is_ok()
}

fn validate_ed25519_public_key(key: &str, field: &'static str) -> Result<(), ProviderError> {
    let encoded = key
        .strip_prefix("ssh-ed25519 ")
        .ok_or(ProviderError::InvalidField(field))?;
    if encoded.len() > 100 {
        return Err(ProviderError::InvalidField(field));
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| ProviderError::InvalidField(field))?;
    if bytes.len() != 51
        || &bytes[..19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
        || STANDARD.encode(&bytes) != encoded
    {
        return Err(ProviderError::InvalidField(field));
    }
    Ok(())
}

fn valid_safe_absolute_path(raw: &str) -> bool {
    let path = Path::new(raw);
    path.is_absolute()
        && raw.len() <= 512
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        && !path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
}
