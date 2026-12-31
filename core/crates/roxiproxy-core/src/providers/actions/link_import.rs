use crate::providers::{
    actions::subscription_import::{current_profiles, decode_payload, parse_vless_share},
    dto::{
        ImportedSubscriptionProfile, MAX_SUBSCRIPTION_IMPORT_BYTES, ManualAuthInput,
        ManualConnectionInput, ManualFingerprint, ManualSecurityInput, ManualShadowsocksMethod,
        ManualTransportInput, SubscriptionImportPreview, SubscriptionImportReceipt,
        SubscriptionImportRow, SubscriptionImportState,
    },
    errors::ProviderError,
    models::{Credential, EngineId, ManualConnection, Profile, ProfileSpec, Protocol},
    repositories::SqliteProfiles,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use rustix::fs::{Mode, OFlags};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::Read,
    path::Path,
};
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

const MAX_IMPORT_ROWS: usize = 250;

pub(crate) struct ParsedLink {
    pub(crate) index: usize,
    pub(crate) spec: ProfileSpec,
    pub(crate) credential: Option<Credential>,
    pub(crate) fingerprint: [u8; 32],
    pub(crate) vless_encryption: bool,
}

struct ParsedLinkPayload {
    raw: Zeroizing<Vec<u8>>,
    items: Vec<ParsedLink>,
}

pub(crate) fn protocol_label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Vless => "vless",
        Protocol::Vmess => "vmess",
        Protocol::Trojan => "trojan",
        Protocol::Shadowsocks => "shadowsocks",
        Protocol::Socks5 => "socks5",
        Protocol::Http => "http",
        Protocol::Https => "https",
        Protocol::Ssh => "ssh",
        Protocol::Hysteria2 => "hysteria2",
        Protocol::Tuic => "tuic",
        Protocol::Wireguard => "wireguard",
        Protocol::Openvpn => "openvpn",
    }
}

fn decode_b64_utf8(input: &str) -> Result<Zeroizing<String>, ProviderError> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = STANDARD
        .decode(compact.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(compact.as_bytes()))
        .or_else(|_| URL_SAFE_NO_PAD.decode(compact.as_bytes()))
        .or_else(|_| URL_SAFE.decode(compact.as_bytes()))
        .map_err(|_| ProviderError::InvalidField("link"))?;
    let mut decoded = Zeroizing::new(decoded);
    match String::from_utf8(std::mem::take(&mut *decoded)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(err) => {
            let _ = Zeroizing::new(err.into_bytes());
            Err(ProviderError::InvalidField("link"))
        }
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| value.to_owned())
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn fragment_label(uri: &Url, fallback: &str) -> String {
    uri.fragment()
        .map(percent_decode)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .unwrap_or_else(|| fallback.to_owned())
}

fn host_string(uri: &Url) -> Result<String, ProviderError> {
    match uri.host().ok_or(ProviderError::InvalidField("host"))? {
        Host::Domain(value) => Ok(value.to_owned()),
        Host::Ipv4(value) => Ok(value.to_string()),
        Host::Ipv6(value) => Ok(value.to_string()),
    }
}

fn fingerprint_for(
    spec: &ProfileSpec,
    credential: Option<&Credential>,
) -> Result<[u8; 32], ProviderError> {
    let bytes = serde_json::to_vec(&(
        spec.engine,
        spec.protocol,
        &spec.host,
        spec.port,
        spec.transport,
        spec.security,
    ))
    .map_err(|_| ProviderError::Credential)?;
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(&bytes);
    if let Some(secret) = credential {
        digest.update(&[1]);
        digest.update(secret.expose());
    } else {
        digest.update(&[0]);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.finish().as_ref());
    Ok(out)
}

pub(crate) fn parse_fp(value: Option<&str>) -> Result<Option<ManualFingerprint>, ProviderError> {
    match value.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some("chrome") => Ok(Some(ManualFingerprint::Chrome)),
        Some("firefox") => Ok(Some(ManualFingerprint::Firefox)),
        Some("safari") => Ok(Some(ManualFingerprint::Safari)),
        Some(_) => Err(ProviderError::InvalidField("fingerprint")),
    }
}

pub(crate) fn parse_alpn(value: Option<&str>) -> Option<Vec<String>> {
    value
        .map(|raw| {
            raw.split(',')
                .map(|part| part.trim().to_owned())
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|list| !list.is_empty())
}

pub(crate) fn parse_transport(
    network: &str,
    path: Option<&str>,
    host: Option<&str>,
    service_name: Option<&str>,
) -> Result<ManualTransportInput, ProviderError> {
    match network {
        "" | "tcp" | "raw" => Ok(ManualTransportInput::Tcp),
        "ws" | "websocket" => Ok(ManualTransportInput::Websocket {
            path: path.filter(|s| !s.is_empty()).unwrap_or("/").to_owned(),
            host: host
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        }),
        "grpc" => Ok(ManualTransportInput::Grpc {
            service_name: service_name.unwrap_or("").trim().to_owned(),
        }),
        _ => Err(ProviderError::UnsupportedOperation),
    }
}

pub(crate) fn from_manual(
    index: usize,
    input: ManualConnectionInput,
) -> Result<ParsedLink, ProviderError> {
    let conn = ManualConnection::from_input(input)?;
    let fingerprint = fingerprint_for(&conn.spec, conn.credential.as_ref())?;
    Ok(ParsedLink {
        index,
        spec: conn.spec,
        credential: conn.credential,
        fingerprint,
        vless_encryption: conn.vless_encryption,
    })
}

fn parse_vmess_share(index: usize, line: &str) -> Result<ParsedLink, ProviderError> {
    let encoded = line
        .strip_prefix("vmess://")
        .ok_or(ProviderError::InvalidField("vmess_link"))?;
    let json_text = decode_b64_utf8(encoded)?;
    let mut data: Value = serde_json::from_slice(json_text.as_bytes())
        .map_err(|_| ProviderError::InvalidField("vmess_link"))?;
    let obj = data
        .as_object()
        .ok_or(ProviderError::InvalidField("vmess_link"))?;
    let str_field = |key: &str| {
        obj.get(key)
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let host = str_field("add").ok_or(ProviderError::InvalidField("host"))?;
    let port: u16 = match obj.get("port") {
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .ok_or(ProviderError::InvalidField("port"))?,
        Some(Value::String(s)) => s
            .trim()
            .parse::<u16>()
            .map_err(|_| ProviderError::InvalidField("port"))?,
        _ => return Err(ProviderError::InvalidField("port")),
    };
    let uuid = str_field("id").ok_or(ProviderError::InvalidField("vmess_uuid"))?;
    let label = str_field("ps").unwrap_or_else(|| host.clone());
    let header_type = str_field("type").unwrap_or_default();
    if !header_type.is_empty() && header_type != "none" {
        return Err(ProviderError::UnsupportedOperation);
    }
    let network = str_field("net").unwrap_or_else(|| "tcp".into());
    let path = str_field("path");
    let ws_host = str_field("host");
    let transport = parse_transport(
        &network,
        path.as_deref(),
        ws_host.as_deref(),
        path.as_deref(),
    )?;
    let tls_val = str_field("tls").unwrap_or_default();
    let security = match tls_val.as_str() {
        "" | "none" => ManualSecurityInput::None,
        "tls" => ManualSecurityInput::Tls {
            server_name: str_field("sni").unwrap_or_else(|| host.clone()),
            alpn: parse_alpn(str_field("alpn").as_deref()),
            fingerprint: parse_fp(str_field("fp").as_deref())?,
        },
        _ => return Err(ProviderError::InvalidField("security")),
    };
    let input = ManualConnectionInput {
        schema_version: 1,
        label,
        engine: EngineId::SingBox,
        protocol: Protocol::Vmess,
        host,
        port,
        transport,
        security,
        auth: ManualAuthInput::Vmess { uuid },
    };
    if let Value::Object(map) = &mut data {
        for value in map.values_mut() {
            if let Value::String(s) = value {
                s.zeroize();
            }
        }
    }
    from_manual(index, input)
}

fn query_map(uri: &Url) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (k, v) in uri.query_pairs() {
        map.insert(k.into_owned(), v.into_owned());
    }
    map
}

fn parse_trojan_share(index: usize, line: &str) -> Result<ParsedLink, ProviderError> {
    let uri = Url::parse(line).map_err(|_| ProviderError::InvalidField("trojan_link"))?;
    let host = host_string(&uri)?;
    let port = uri.port().ok_or(ProviderError::InvalidField("port"))?;
    let mut password = Zeroizing::new(percent_decode(uri.username()));
    if password.is_empty() || uri.password().is_some() {
        return Err(ProviderError::InvalidField("trojan_password"));
    }
    let query = query_map(&uri);
    let network = query.get("type").map(String::as_str).unwrap_or("tcp");
    let transport = parse_transport(
        network,
        query.get("path").map(String::as_str),
        query.get("host").map(String::as_str),
        query
            .get("serviceName")
            .or_else(|| query.get("service_name"))
            .map(String::as_str),
    )?;
    let sec = query.get("security").map(String::as_str).unwrap_or("tls");
    let security = match sec {
        "none" => ManualSecurityInput::None,
        "tls" => ManualSecurityInput::Tls {
            server_name: query
                .get("sni")
                .or_else(|| query.get("serverName"))
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| host.clone()),
            alpn: parse_alpn(query.get("alpn").map(String::as_str)),
            fingerprint: parse_fp(query.get("fp").map(String::as_str))?,
        },
        _ => return Err(ProviderError::InvalidField("security")),
    };
    let label = fragment_label(&uri, &host);
    let input = ManualConnectionInput {
        schema_version: 1,
        label,
        engine: EngineId::SingBox,
        protocol: Protocol::Trojan,
        host,
        port,
        transport,
        security,
        auth: ManualAuthInput::Trojan {
            password: std::mem::take(&mut *password),
        },
    };
    from_manual(index, input)
}

fn parse_ss_share(index: usize, line: &str) -> Result<ParsedLink, ProviderError> {
    let uri = Url::parse(line).map_err(|_| ProviderError::InvalidField("ss_link"))?;
    if uri.query().is_some_and(|q| !q.trim().is_empty()) {
        return Err(ProviderError::UnsupportedOperation);
    }
    let host = host_string(&uri)?;
    let port = uri.port().ok_or(ProviderError::InvalidField("port"))?;
    let creds = Zeroizing::new(if let Some(pass) = uri.password() {
        format!(
            "{}:{}",
            percent_decode(uri.username()),
            percent_decode(pass)
        )
    } else {
        decode_b64_utf8(&percent_decode(uri.username()))?.to_string()
    });
    let (method_raw, password_raw) = creds
        .split_once(':')
        .ok_or(ProviderError::InvalidField("ss_credential"))?;
    let method = match method_raw {
        "aes-128-gcm" => ManualShadowsocksMethod::Aes128Gcm,
        "aes-256-gcm" => ManualShadowsocksMethod::Aes256Gcm,
        "chacha20-ietf-poly1305" => ManualShadowsocksMethod::Chacha20IetfPoly1305,
        _ => return Err(ProviderError::UnsupportedOperation),
    };
    let label = fragment_label(&uri, &host);
    let input = ManualConnectionInput {
        schema_version: 1,
        label,
        engine: EngineId::SingBox,
        protocol: Protocol::Shadowsocks,
        host,
        port,
        transport: ManualTransportInput::Tcp,
        security: ManualSecurityInput::None,
        auth: ManualAuthInput::Shadowsocks {
            method,
            password: password_raw.to_owned(),
        },
    };
    from_manual(index, input)
}

fn parse_native_share(
    index: usize,
    line: &str,
    protocol: Protocol,
) -> Result<ParsedLink, ProviderError> {
    let uri = Url::parse(line).map_err(|_| ProviderError::InvalidField("proxy_link"))?;
    let host = host_string(&uri)?;
    let port = uri.port().unwrap_or(match protocol {
        Protocol::Socks5 => 1080,
        Protocol::Https => 443,
        _ => 80,
    });
    let raw_user = uri.username();
    let auth = if raw_user.is_empty() && uri.password().is_none() {
        ManualAuthInput::None
    } else if let Some(pass) = uri.password() {
        ManualAuthInput::Password {
            username: percent_decode(raw_user),
            password: percent_decode(pass),
        }
    } else {
        let decoded = decode_b64_utf8(&percent_decode(raw_user))?;
        let (u, p) = decoded
            .split_once(':')
            .ok_or(ProviderError::InvalidField("proxy_credential"))?;
        ManualAuthInput::Password {
            username: u.to_owned(),
            password: p.to_owned(),
        }
    };
    let security = if protocol == Protocol::Https {
        ManualSecurityInput::Tls {
            server_name: host.clone(),
            alpn: None,
            fingerprint: None,
        }
    } else {
        ManualSecurityInput::None
    };
    let label = fragment_label(&uri, &host);
    let input = ManualConnectionInput {
        schema_version: 1,
        label,
        engine: EngineId::Native,
        protocol,
        host,
        port,
        transport: ManualTransportInput::Tcp,
        security,
        auth,
    };
    from_manual(index, input)
}

fn parse_share_line(index: usize, line: &str) -> Result<ParsedLink, ProviderError> {
    let lower = line.get(..10).unwrap_or(line).to_ascii_lowercase();
    if lower.starts_with("vless://") {
        let share = parse_vless_share(index, line)?;
        return Ok(ParsedLink {
            index: share.index,
            spec: share.spec,
            credential: Some(share.credential),
            fingerprint: share.fingerprint,
            vless_encryption: share.vless_encryption,
        });
    }
    if lower.starts_with("vmess://") {
        return parse_vmess_share(index, line);
    }
    if lower.starts_with("trojan://") {
        return parse_trojan_share(index, line);
    }
    if lower.starts_with("ss://") {
        return parse_ss_share(index, line);
    }
    if lower.starts_with("socks5h://")
        || lower.starts_with("socks5://")
        || lower.starts_with("socks://")
    {
        return parse_native_share(index, line, Protocol::Socks5);
    }
    if lower.starts_with("http://") {
        return parse_native_share(index, line, Protocol::Http);
    }
    if lower.starts_with("https://") {
        return parse_native_share(index, line, Protocol::Https);
    }
    Err(ProviderError::UnsupportedOperation)
}

fn parse_link_payload(
    raw_bytes: &[u8],
    label_override: Option<&str>,
) -> Result<ParsedLinkPayload, ProviderError> {
    let body = decode_payload(raw_bytes)?;
    let lines: Vec<_> = body
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if lines.is_empty() || lines.len() > MAX_IMPORT_ROWS {
        return Err(ProviderError::InvalidField("link_rows"));
    }
    let override_label = label_override.map(str::trim).filter(|s| !s.is_empty());
    if override_label.is_some() && lines.len() != 1 {
        return Err(ProviderError::InvalidField("label"));
    }
    let mut items = lines
        .into_iter()
        .enumerate()
        .map(|(index, line)| parse_share_line(index, line))
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(label) = override_label {
        items[0].spec.label = label.to_owned();
        items[0].spec.validate()?;
    }
    Ok(ParsedLinkPayload {
        raw: Zeroizing::new(raw_bytes.to_vec()),
        items,
    })
}

fn read_link_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    if !path.is_absolute() {
        return Err(ProviderError::InvalidField("link_file"));
    }
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ProviderError::InvalidField("link_file"))?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|_| ProviderError::InvalidField("link_file"))?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_SUBSCRIPTION_IMPORT_BYTES as u64 {
        return Err(ProviderError::InvalidField("link_file"));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(MAX_SUBSCRIPTION_IMPORT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ProviderError::InvalidField("link_file"))?;
    if buf.is_empty() || buf.len() > MAX_SUBSCRIPTION_IMPORT_BYTES {
        return Err(ProviderError::InvalidField("link_file"));
    }
    Ok(buf)
}

fn link_review_token(
    raw: &[u8],
    label_override: Option<&str>,
    profiles: &[Profile],
) -> Result<String, ProviderError> {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"roxiproxy-link-import-v1");
    digest.update(&(raw.len() as u64).to_be_bytes());
    digest.update(raw);
    let label = label_override.map(str::trim).unwrap_or("");
    digest.update(&(label.len() as u64).to_be_bytes());
    digest.update(label.as_bytes());
    for profile in profiles {
        let bytes = serde_json::to_vec(&(
            profile.id.as_str(),
            profile.revision,
            &profile.spec,
            profile.has_credential,
        ))
        .map_err(|_| ProviderError::Storage)?;
        digest.update(&(bytes.len() as u64).to_be_bytes());
        digest.update(&bytes);
    }
    Ok(hex::encode(digest.finish().as_ref()))
}

pub(crate) fn repeated_indexes(items: &[ParsedLink]) -> HashSet<usize> {
    let mut seen = HashSet::new();
    items
        .iter()
        .filter_map(|item| (!seen.insert(item.fingerprint)).then_some(item.index))
        .collect()
}

/// Preview inline share links or a local link file without writing or fetching remote URLs.
pub fn preview_link_import(
    data: &Path,
    raw_bytes: &[u8],
    label_override: Option<&str>,
) -> Result<SubscriptionImportPreview, ProviderError> {
    let payload = parse_link_payload(raw_bytes, label_override)?;
    let existing = current_profiles(data)?;
    let repeated = repeated_indexes(&payload.items);
    let rows = payload
        .items
        .iter()
        .map(|item| SubscriptionImportRow {
            index: item.index,
            label: item.spec.label.clone(),
            engine: item.spec.engine.as_str(),
            protocol: protocol_label(item.spec.protocol),
            host: item.spec.host.clone(),
            port: item.spec.port,
            vless_encryption: item.vless_encryption,
            state: if repeated.contains(&item.index) {
                SubscriptionImportState::Repeated
            } else {
                SubscriptionImportState::Added
            },
        })
        .collect();
    Ok(SubscriptionImportPreview {
        schema_version: 1,
        rows,
        review_token: link_review_token(&payload.raw, label_override, &existing)?,
        existing_profiles: existing.len(),
        writes_performed: false,
        runtime_ready: false,
    })
}

pub fn preview_link_file(
    data: &Path,
    path: &Path,
    label_override: Option<&str>,
) -> Result<SubscriptionImportPreview, ProviderError> {
    let raw = read_link_file(path)?;
    preview_link_import(data, &raw, label_override)
}

/// Atomically persist reviewed share links or local link file entries with encrypted credentials.
pub fn apply_link_import(
    data: &Path,
    raw_bytes: &[u8],
    label_override: Option<&str>,
    expected: &str,
    consent: bool,
) -> Result<SubscriptionImportReceipt, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ProviderError::InvalidField("review_token"));
    }
    let payload = parse_link_payload(raw_bytes, label_override)?;
    let existing = current_profiles(data)?;
    if link_review_token(&payload.raw, label_override, &existing)? != expected {
        return Err(ProviderError::Conflict);
    }
    let mut repo = if data.join("profiles").exists() {
        SqliteProfiles::open_existing_writable(data)?
    } else {
        SqliteProfiles::open(data)?
    };
    let expected = expected.to_owned();
    let label_owned = label_override.map(str::to_owned);
    let total = payload.items.len();
    let inserted = repo.append_link_batch(move |existing| {
        if link_review_token(&payload.raw, label_owned.as_deref(), existing)? != expected {
            return Err(ProviderError::Conflict);
        }
        let mut seen = HashSet::new();
        Ok(payload
            .items
            .into_iter()
            .filter(|item| seen.insert(item.fingerprint))
            .map(|item| (item.index, item.spec, item.credential))
            .collect())
    })?;
    let imported: Vec<_> = inserted
        .into_iter()
        .map(|(index, id)| ImportedSubscriptionProfile {
            index,
            id: id.as_str().to_owned(),
            revision: 1,
        })
        .collect();
    Ok(SubscriptionImportReceipt {
        schema_version: 1,
        skipped_repeated: total.saturating_sub(imported.len()),
        runtime_ready: false,
        imported,
    })
}

pub fn apply_link_file(
    data: &Path,
    path: &Path,
    label_override: Option<&str>,
    expected: &str,
    consent: bool,
) -> Result<SubscriptionImportReceipt, ProviderError> {
    let raw = read_link_file(path)?;
    apply_link_import(data, &raw, label_override, expected, consent)
}
