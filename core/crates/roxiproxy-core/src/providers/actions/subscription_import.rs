use crate::providers::{
    adapters::read_subscription_source,
    dto::{
        ImportedSubscriptionProfile, MAX_SUBSCRIPTION_IMPORT_BYTES, SubscriptionImportPreview,
        SubscriptionImportReceipt, SubscriptionImportRow, SubscriptionImportState,
    },
    errors::ProviderError,
    models::{
        Credential, Destination, EngineId, Profile, ProfileSpec, Protocol, Security, Transport,
        validate_vless_encryption,
    },
    repositories::SqliteProfiles,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    ops::Deref,
    path::Path,
};
use url::{Host, Url, form_urlencoded};
use zeroize::{Zeroize, Zeroizing};

const MAX_IMPORT_ROWS: usize = 250;

pub(crate) struct ImportedShare {
    pub(crate) index: usize,
    pub(crate) spec: ProfileSpec,
    pub(crate) credential: Credential,
    pub(crate) fingerprint: [u8; 32],
    pub(crate) vless_encryption: bool,
}
struct ParsedPayload {
    raw: Zeroizing<Vec<u8>>,
    items: Vec<ImportedShare>,
}
struct QueryValues(HashMap<String, String>);
impl Deref for QueryValues {
    type Target = HashMap<String, String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for QueryValues {
    fn drop(&mut self) {
        self.0.values_mut().for_each(Zeroize::zeroize);
    }
}

pub(crate) fn decode_payload(raw: &[u8]) -> Result<Zeroizing<String>, ProviderError> {
    if raw.is_empty() || raw.len() > MAX_SUBSCRIPTION_IMPORT_BYTES {
        return Err(ProviderError::InvalidField("subscription_size"));
    }
    let text = std::str::from_utf8(raw).map_err(|_| ProviderError::InvalidField("subscription"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text).trim();
    if text.contains("://") {
        return Ok(Zeroizing::new(text.to_owned()));
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = STANDARD
        .decode(compact.as_bytes())
        .or_else(|_| URL_SAFE_NO_PAD.decode(compact.as_bytes()))
        .or_else(|_| URL_SAFE.decode(compact.as_bytes()))
        .map_err(|_| ProviderError::InvalidField("subscription"))?;
    let mut decoded = Zeroizing::new(decoded);
    let body = match String::from_utf8(std::mem::take(&mut *decoded)) {
        Ok(body) => body,
        Err(error) => {
            let _bytes = Zeroizing::new(error.into_bytes());
            return Err(ProviderError::InvalidField("subscription"));
        }
    };
    Ok(Zeroizing::new(body))
}

fn parse_source(source: &str) -> Result<ParsedPayload, ProviderError> {
    let raw = Zeroizing::new(read_subscription_source(source)?);
    let body = decode_payload(&raw)?;
    let lines: Vec<_> = body
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() || lines.len() > MAX_IMPORT_ROWS {
        return Err(ProviderError::InvalidField("subscription_rows"));
    }
    let items = lines
        .into_iter()
        .enumerate()
        .map(|(index, line)| parse_vless_share(index, line))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ParsedPayload { raw, items })
}

pub(crate) fn parse_vless_share(index: usize, line: &str) -> Result<ImportedShare, ProviderError> {
    let uri = Url::parse(line).map_err(|_| ProviderError::InvalidField("subscription_link"))?;
    if uri.scheme() != "vless"
        || uri.host().is_none()
        || uri.password().is_some()
        || uri.port().is_none()
    {
        return Err(ProviderError::InvalidField("subscription_link"));
    }
    let host = match uri.host().ok_or(ProviderError::InvalidField("host"))? {
        Host::Domain(value) => value.to_owned(),
        Host::Ipv4(value) => value.to_string(),
        Host::Ipv6(value) => value.to_string(),
    };
    let port = uri.port().ok_or(ProviderError::InvalidField("port"))?;
    let mut query = QueryValues(HashMap::new());
    for (key, value) in uri.query_pairs() {
        query.0.insert(key.into_owned(), value.into_owned());
    }
    const ALLOWED: &[&str] = &[
        "encryption",
        "security",
        "sni",
        "serverName",
        "type",
        "host",
        "path",
        "flow",
        "serviceName",
        "service_name",
        "fp",
        "alpn",
        "pbk",
        "sid",
        "spx",
    ];
    if query
        .keys()
        .any(|key| !ALLOWED.iter().any(|allowed| key == allowed))
    {
        return Err(ProviderError::InvalidField("subscription_option"));
    }

    let uuid = uri.username();
    if !valid_uuid(uuid) {
        return Err(ProviderError::InvalidField("vless_uuid"));
    }
    let encryption = query
        .get("encryption")
        .filter(|value| !value.is_empty() && value.as_str() != "none")
        .map(|value| Zeroizing::new(value.clone()));
    if let Some(value) = encryption.as_deref() {
        validate_vless_encryption(value)?;
    }
    let engine = if encryption.is_some() {
        EngineId::Xray
    } else {
        EngineId::SingBox
    };

    let transport_value = query.get("type").map(String::as_str).unwrap_or("tcp");
    let (transport, transport_json) = match transport_value {
        "tcp" | "raw" => (Transport::Tcp, json!({"kind":"tcp"})),
        "ws" | "websocket" => {
            let path = query.get("path").map(String::as_str).unwrap_or("/");
            let host_header = query.get("host").cloned().filter(|v| !v.is_empty());
            if !path.starts_with('/')
                || path.len() > 1024
                || path.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(ProviderError::InvalidField("websocket_path"));
            }
            if host_header
                .as_deref()
                .is_some_and(|value| Destination::new(value, 443).is_err())
            {
                return Err(ProviderError::InvalidField("websocket_host"));
            }
            (
                Transport::Websocket,
                json!({"kind":"websocket","path":path,"host":host_header}),
            )
        }
        "grpc" => {
            let service_name = query
                .get("serviceName")
                .or_else(|| query.get("service_name"))
                .map(String::as_str)
                .unwrap_or("");
            if service_name.is_empty()
                || service_name.len() > 128
                || !service_name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte))
            {
                return Err(ProviderError::InvalidField("grpc_service_name"));
            }
            (
                Transport::Grpc,
                json!({"kind":"grpc","service_name":service_name}),
            )
        }
        _ => return Err(ProviderError::UnsupportedOperation),
    };
    let non_empty = |key: &str| query.get(key).is_some_and(|value| !value.is_empty());
    if (transport != Transport::Websocket && (non_empty("path") || non_empty("host")))
        || (transport != Transport::Grpc && (non_empty("serviceName") || non_empty("service_name")))
    {
        return Err(ProviderError::InvalidField("subscription_option"));
    }

    let security_value = query.get("security").map(String::as_str).unwrap_or("none");
    let server_name = query
        .get("sni")
        .or_else(|| query.get("serverName"))
        .map(String::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(&host);
    let tls_fingerprint = query
        .get("fp")
        .map(String::as_str)
        .filter(|value| !value.is_empty());
    let reality_fingerprint = tls_fingerprint.unwrap_or("chrome");
    if tls_fingerprint.is_some_and(|value| !matches!(value, "chrome" | "firefox" | "safari")) {
        return Err(ProviderError::InvalidField("fingerprint"));
    }
    let alpn = query
        .get("alpn")
        .map(|value| value.split(',').map(str::to_owned).collect::<Vec<_>>());
    if alpn.as_ref().is_some_and(|values| {
        values.is_empty()
            || values.len() > 2
            || values
                .iter()
                .any(|value| !matches!(value.as_str(), "h2" | "http/1.1"))
    }) {
        return Err(ProviderError::InvalidField("alpn"));
    }
    if query.get("spx").is_some_and(|value| !value.is_empty()) {
        return Err(ProviderError::UnsupportedOperation);
    }
    if tls_fingerprint.is_some() && security_value == "none" {
        return Err(ProviderError::InvalidField("fingerprint"));
    }
    if (security_value == "none"
        && (non_empty("sni") || non_empty("serverName") || non_empty("alpn")))
        || (security_value != "reality" && (non_empty("pbk") || non_empty("sid")))
        || (security_value == "reality" && non_empty("alpn"))
    {
        return Err(ProviderError::InvalidField("subscription_option"));
    }
    if Destination::new(server_name, 443).is_err() {
        return Err(ProviderError::InvalidField("server_name"));
    }
    let (security, security_json) = match security_value {
        "none" => (Security::None, json!({"kind":"none"})),
        "tls" => (
            Security::Tls,
            json!({"kind":"tls","server_name":server_name,"alpn":alpn,"fingerprint":tls_fingerprint}),
        ),
        "reality" => {
            let public_key = query
                .get("pbk")
                .filter(|value| !value.is_empty())
                .ok_or(ProviderError::InvalidField("reality_public_key"))?;
            let short_id = query.get("sid").map(String::as_str).unwrap_or("");
            (
                Security::Reality,
                json!({"kind":"reality","server_name":server_name,"public_key":public_key,"short_id":short_id,"fingerprint":reality_fingerprint}),
            )
        }
        _ => return Err(ProviderError::InvalidField("security")),
    };
    if security == Security::None
        && encryption.is_none()
        && host.parse::<IpAddr>().map_or(true, |ip| !ip.is_loopback())
    {
        return Err(ProviderError::InvalidField("vless_security"));
    }
    let flow = query.get("flow").cloned().filter(|value| !value.is_empty());
    if flow
        .as_deref()
        .is_some_and(|value| value != "xtls-rprx-vision")
        || (flow.is_some()
            && encryption.is_none()
            && (transport != Transport::Tcp || security == Security::None))
    {
        return Err(ProviderError::InvalidField("vless_flow"));
    }

    let label = uri
        .fragment()
        .and_then(|fragment| form_urlencoded::parse(fragment.as_bytes()).next())
        .map(|(label, _)| label.into_owned())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| host.clone());
    let spec = ProfileSpec {
        label,
        engine,
        protocol: Protocol::Vless,
        host,
        port,
        transport,
        security,
    };
    spec.validate()?;

    let mut auth =
        json!({"kind":"vless","uuid":uuid,"flow":flow,"encryption":encryption.as_deref()});
    let mut options = json!({
        "schema_version":2,
        "auth":auth,
        "transport":transport_json,
        "security":security_json,
    });
    wipe_json(&mut auth);
    let mut secret_bytes =
        Zeroizing::new(serde_json::to_vec(&options).map_err(|_| ProviderError::Credential)?);
    wipe_json(&mut options);
    let credential = Credential::new(std::mem::take(&mut *secret_bytes))?;
    let fingerprint = identity(&spec, &credential)?;
    Ok(ImportedShare {
        index,
        spec,
        credential,
        fingerprint,
        vless_encryption: encryption.is_some(),
    })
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

fn identity(spec: &ProfileSpec, credential: &Credential) -> Result<[u8; 32], ProviderError> {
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
    digest.update(credential.expose());
    let mut result = [0; 32];
    result.copy_from_slice(digest.finish().as_ref());
    Ok(result)
}

fn wipe_json(value: &mut Value) {
    match value {
        Value::String(value) => value.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(wipe_json),
        Value::Object(values) => values.values_mut().for_each(wipe_json),
        _ => (),
    }
}

fn review_token(raw: &[u8], profiles: &[Profile]) -> Result<String, ProviderError> {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"roxiproxy-subscription-import-v1");
    digest.update(&(raw.len() as u64).to_be_bytes());
    digest.update(raw);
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

fn repeated_row_indexes(items: &[ImportedShare]) -> HashSet<usize> {
    let mut seen = HashSet::new();
    items
        .iter()
        .filter_map(|item| (!seen.insert(item.fingerprint)).then_some(item.index))
        .collect()
}

pub(crate) fn current_profiles(data: &Path) -> Result<Vec<Profile>, ProviderError> {
    let directory = data.join("profiles");
    match std::fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(ProviderError::Storage),
        Ok(_) => SqliteProfiles::open_existing(data)?.metadata_snapshot(),
    }
}

pub fn preview_subscription_import(
    data: &Path,
    source: &str,
) -> Result<SubscriptionImportPreview, ProviderError> {
    let payload = parse_source(source)?;
    let existing = current_profiles(data)?;
    let repeated = repeated_row_indexes(&payload.items);
    let rows = payload
        .items
        .iter()
        .map(|item| SubscriptionImportRow {
            index: item.index,
            label: item.spec.label.clone(),
            engine: item.spec.engine.as_str(),
            protocol: "vless",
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
        review_token: review_token(&payload.raw, &existing)?,
        existing_profiles: existing.len(),
        writes_performed: false,
        runtime_ready: false,
    })
}

pub fn apply_subscription_import(
    data: &Path,
    source: &str,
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
    let payload = parse_source(source)?;
    let existing = current_profiles(data)?;
    if review_token(&payload.raw, &existing)? != expected {
        return Err(ProviderError::Conflict);
    }
    let mut repo = if data.join("profiles").exists() {
        SqliteProfiles::open_existing_writable(data)?
    } else {
        SqliteProfiles::open(data)?
    };
    let expected = expected.to_owned();
    let total = payload.items.len();
    let inserted = repo.append_subscription_batch(move |existing| {
        if review_token(&payload.raw, existing)? != expected {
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
