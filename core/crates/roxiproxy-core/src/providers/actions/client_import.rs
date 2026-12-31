use crate::providers::{
    actions::{
        link_import::{
            ParsedLink, from_manual, parse_alpn, parse_fp, parse_transport, protocol_label,
            repeated_indexes,
        },
        subscription_import::current_profiles,
    },
    dto::{
        ImportedSubscriptionProfile, ManualAuthInput, ManualConnectionInput, ManualFingerprint,
        ManualSecurityInput, ManualShadowsocksMethod, ManualVlessFlow, SubscriptionImportPreview,
        SubscriptionImportReceipt, SubscriptionImportRow, SubscriptionImportState,
    },
    errors::ProviderError,
    models::{EngineId, Profile, Protocol, build_singbox_input},
    repositories::SqliteProfiles,
};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, Value};
use std::{
    collections::{HashMap, HashSet},
    env,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

const MAX_CLIENT_PROFILES: usize = 250;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesktopClient {
    Throne,
    V2rayN,
}

impl DesktopClient {
    pub fn parse(raw: &str) -> Result<Self, ProviderError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "throne" => Ok(Self::Throne),
            "v2rayn" => Ok(Self::V2rayN),
            _ => Err(ProviderError::InvalidField("client")),
        }
    }

    pub fn db_filename(self) -> &'static str {
        match self {
            Self::Throne => "throne.db",
            Self::V2rayN => "guiNDB.db",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Throne => "throne",
            Self::V2rayN => "v2rayn",
        }
    }
}

fn find_database(client: DesktopClient, explicit: Option<&Path>) -> Option<PathBuf> {
    let filename = client.db_filename();
    if let Some(location) = explicit {
        if location.is_file() {
            return Some(location.to_path_buf());
        }
        return [
            location.to_path_buf(),
            location.join("config"),
            location.join("guiConfigs"),
            location.join("binConfigs"),
        ]
        .into_iter()
        .map(|dir| dir.join(filename))
        .find(|candidate| candidate.is_file());
    }
    let home = env::var_os("HOME").map(PathBuf::from)?;
    let config = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".config"));
    let data = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".local/share"));
    let names = match client {
        DesktopClient::Throne => ["Throne", "throne"],
        DesktopClient::V2rayN => ["v2rayN", "v2rayn"],
    };
    let mut dirs = Vec::new();
    for parent in [config, data] {
        for name in names {
            let base = parent.join(name);
            dirs.push(base.join("config"));
            dirs.push(base.join("guiConfigs"));
            dirs.push(base);
        }
    }
    if client == DesktopClient::Throne {
        dirs.push(home.join(".var/app/io.github.throneproj.Throne/config/Throne/config"));
    }
    dirs.into_iter()
        .map(|dir| dir.join(filename))
        .find(|candidate| candidate.is_file())
}

fn open_client_db(path: &Path) -> Result<Connection, ProviderError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| ProviderError::InvalidField("client_db"))?;
    conn.busy_timeout(Duration::from_secs(3))
        .map_err(|_| ProviderError::InvalidField("client_db"))?;
    conn.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;",
    )
    .map_err(|_| ProviderError::InvalidField("client_db"))?;
    Ok(conn)
}

fn throne_items(conn: &Connection) -> Result<Vec<ParsedLink>, ProviderError> {
    let mut stmt = conn
        .prepare("SELECT name, outbound_json FROM profiles LIMIT ?1")
        .map_err(|_| ProviderError::InvalidField("client_db"))?;
    let mut rows = stmt
        .query([(MAX_CLIENT_PROFILES + 1) as i64])
        .map_err(|_| ProviderError::InvalidField("client_db"))?;
    let mut items = Vec::new();
    let mut row_count = 0usize;
    while let Some(row) = rows
        .next()
        .map_err(|_| ProviderError::InvalidField("client_db"))?
    {
        row_count += 1;
        if row_count > MAX_CLIENT_PROFILES {
            return Err(ProviderError::InvalidField("client_profile_limit"));
        }
        let name: Option<String> = row.get(0).ok();
        let raw_json: Zeroizing<String> = Zeroizing::new(match row.get::<_, String>(1) {
            Ok(v) => v,
            Err(_) => continue,
        });
        let Ok(parsed) = serde_json::from_str::<Value>(raw_json.as_str()) else {
            continue;
        };
        let candidates: Vec<&Map<String, Value>> = match &parsed {
            Value::Object(map) => {
                if let Some(arr) = map.get("outbounds").and_then(Value::as_array) {
                    arr.iter().filter_map(Value::as_object).collect()
                } else {
                    vec![map]
                }
            }
            _ => continue,
        };
        for obj in candidates {
            let label = name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| obj.get("tag").and_then(Value::as_str))
                .or_else(|| obj.get("server").and_then(Value::as_str))
                .unwrap_or("Imported")
                .to_owned();
            if let Ok(input) = build_singbox_input(obj, label)
                && let Ok(link) = from_manual(items.len(), input)
            {
                items.push(link);
                if items.len() > MAX_CLIENT_PROFILES {
                    return Err(ProviderError::InvalidField("client_profile_limit"));
                }
            }
        }
    }
    Ok(items)
}

fn value_ref_string(val: ValueRef<'_>) -> Option<String> {
    match val {
        ValueRef::Text(bytes) => String::from_utf8(bytes.to_vec()).ok(),
        ValueRef::Integer(n) => Some(n.to_string()),
        ValueRef::Real(f) => Some(f.to_string()),
        _ => None,
    }
}

fn v2rayn_row_to_input(row: &HashMap<String, String>) -> Option<ManualConnectionInput> {
    let get = |key: &str| {
        row.get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let config_type: i64 = get("configtype")?.parse().ok()?;
    if row
        .get("allowinsecure")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        return None;
    }
    if let Some(extra) = get("transportextra")
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&extra)
        && !map.is_empty()
    {
        return None;
    }
    let proto_extra: Map<String, Value> = get("protoextra")
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| match v {
            Value::Object(m) => Some(
                m.into_iter()
                    .map(|(k, v)| (k.to_ascii_lowercase(), v))
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default();
    let proto_str = |key: &str| {
        proto_extra
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };

    let host = get("address")?;
    let port: u16 = get("port")?.parse().ok()?;
    if port == 0 {
        return None;
    }
    let label = get("remarks").unwrap_or_else(|| host.clone());
    let network = get("network").unwrap_or_else(|| "tcp".into());
    let secret = get("password").or_else(|| get("id")).unwrap_or_default();
    let stream_sec = get("streamsecurity").unwrap_or_else(|| "none".into());
    let sni = get("sni").unwrap_or_else(|| host.clone());
    let fp = parse_fp(get("fingerprint").as_deref()).ok().flatten();
    let alpn = parse_alpn(get("alpn").as_deref());

    let (engine, protocol, auth, transport, security) = match config_type {
        1 => {
            let transport = parse_transport(
                &network,
                get("path").as_deref(),
                get("requesthost").as_deref(),
                get("path").as_deref(),
            )
            .ok()?;
            let security = match stream_sec.as_str() {
                "tls" => ManualSecurityInput::Tls {
                    server_name: sni,
                    alpn,
                    fingerprint: fp,
                },
                "none" | "" => ManualSecurityInput::None,
                _ => return None,
            };
            (
                EngineId::SingBox,
                Protocol::Vmess,
                ManualAuthInput::Vmess { uuid: secret },
                transport,
                security,
            )
        }
        3 => {
            let method_raw = proto_str("ssmethod")
                .or_else(|| get("security"))
                .unwrap_or_default();
            let method = match method_raw.as_str() {
                "aes-128-gcm" => ManualShadowsocksMethod::Aes128Gcm,
                "aes-256-gcm" => ManualShadowsocksMethod::Aes256Gcm,
                "chacha20-ietf-poly1305" => ManualShadowsocksMethod::Chacha20IetfPoly1305,
                _ => return None,
            };
            (
                EngineId::SingBox,
                Protocol::Shadowsocks,
                ManualAuthInput::Shadowsocks {
                    method,
                    password: secret,
                },
                parse_transport("tcp", None, None, None).ok()?,
                ManualSecurityInput::None,
            )
        }
        4 => {
            let auth = match get("username") {
                Some(username) if !secret.is_empty() => ManualAuthInput::Password {
                    username,
                    password: secret,
                },
                None if secret.is_empty() => ManualAuthInput::None,
                _ => return None,
            };
            (
                EngineId::Native,
                Protocol::Socks5,
                auth,
                parse_transport("tcp", None, None, None).ok()?,
                ManualSecurityInput::None,
            )
        }
        5 => {
            let transport = parse_transport(
                &network,
                get("path").as_deref(),
                get("requesthost").as_deref(),
                get("path").as_deref(),
            )
            .ok()?;
            let flow = match proto_str("flow").or_else(|| get("flow")).as_deref() {
                Some("xtls-rprx-vision") => Some(ManualVlessFlow::Vision),
                Some("") | None => None,
                Some(_) => return None,
            };
            let security = match stream_sec.as_str() {
                "tls" => ManualSecurityInput::Tls {
                    server_name: sni,
                    alpn,
                    fingerprint: fp,
                },
                "reality" => ManualSecurityInput::Reality {
                    server_name: sni,
                    public_key: get("publickey")?,
                    short_id: get("shortid").unwrap_or_default(),
                    fingerprint: fp.unwrap_or(ManualFingerprint::Chrome),
                },
                "none" | "" => ManualSecurityInput::None,
                _ => return None,
            };
            (
                EngineId::SingBox,
                Protocol::Vless,
                ManualAuthInput::Vless {
                    uuid: secret,
                    flow,
                    encryption: None,
                },
                transport,
                security,
            )
        }
        6 => {
            let transport = parse_transport(
                &network,
                get("path").as_deref(),
                get("requesthost").as_deref(),
                get("path").as_deref(),
            )
            .ok()?;
            let security = match stream_sec.as_str() {
                "tls" | "" => ManualSecurityInput::Tls {
                    server_name: sni,
                    alpn,
                    fingerprint: fp,
                },
                "none" => ManualSecurityInput::None,
                _ => return None,
            };
            (
                EngineId::SingBox,
                Protocol::Trojan,
                ManualAuthInput::Trojan { password: secret },
                transport,
                security,
            )
        }
        10 => {
            let auth = match get("username") {
                Some(username) if !secret.is_empty() => ManualAuthInput::Password {
                    username,
                    password: secret,
                },
                None if secret.is_empty() => ManualAuthInput::None,
                _ => return None,
            };
            let (protocol, security) = if stream_sec == "tls" {
                (
                    Protocol::Https,
                    ManualSecurityInput::Tls {
                        server_name: host.clone(),
                        alpn: None,
                        fingerprint: None,
                    },
                )
            } else {
                (Protocol::Http, ManualSecurityInput::None)
            };
            (
                EngineId::Native,
                protocol,
                auth,
                parse_transport("tcp", None, None, None).ok()?,
                security,
            )
        }
        _ => return None,
    };

    Some(ManualConnectionInput {
        schema_version: 1,
        label,
        engine,
        protocol,
        host,
        port,
        transport,
        security,
        auth,
    })
}

fn v2rayn_items(conn: &Connection) -> Result<Vec<ParsedLink>, ProviderError> {
    let mut stmt = conn
        .prepare("SELECT * FROM ProfileItem LIMIT ?1")
        .map_err(|_| ProviderError::InvalidField("client_db"))?;
    let col_names: Vec<String> = stmt
        .column_names()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let mut rows = stmt
        .query([(MAX_CLIENT_PROFILES + 1) as i64])
        .map_err(|_| ProviderError::InvalidField("client_db"))?;
    let mut items = Vec::new();
    let mut row_count = 0usize;
    while let Some(row) = rows
        .next()
        .map_err(|_| ProviderError::InvalidField("client_db"))?
    {
        row_count += 1;
        if row_count > MAX_CLIENT_PROFILES {
            return Err(ProviderError::InvalidField("client_profile_limit"));
        }
        let mut map = HashMap::with_capacity(col_names.len());
        for (idx, col) in col_names.iter().enumerate() {
            if let Ok(val) = row.get_ref(idx)
                && let Some(text) = value_ref_string(val)
            {
                map.insert(col.clone(), text);
            }
        }
        if let Some(input) = v2rayn_row_to_input(&map)
            && let Ok(link) = from_manual(items.len(), input)
        {
            items.push(link);
        }
    }
    Ok(items)
}

fn load_client_items(
    client: DesktopClient,
    explicit: Option<&Path>,
) -> Result<Vec<ParsedLink>, ProviderError> {
    let db_path = find_database(client, explicit).ok_or(ProviderError::NotFound)?;
    let conn = open_client_db(&db_path)?;
    let items = match client {
        DesktopClient::Throne => throne_items(&conn)?,
        DesktopClient::V2rayN => v2rayn_items(&conn)?,
    };
    if items.is_empty() {
        return Err(ProviderError::InvalidField("client_no_supported_profiles"));
    }
    Ok(items)
}

fn client_review_token(
    client: DesktopClient,
    items: &[ParsedLink],
    profiles: &[Profile],
) -> Result<String, ProviderError> {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"roxiproxy-client-import-v1");
    digest.update(client.as_str().as_bytes());
    for item in items {
        digest.update(&(item.index as u64).to_be_bytes());
        digest.update(&item.fingerprint);
        let label = item.spec.label.as_bytes();
        digest.update(&(label.len() as u64).to_be_bytes());
        digest.update(label);
    }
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

/// Read-only preview of supported profiles from a local Throne or v2rayN SQLite database.
pub fn preview_client_import(
    data: &Path,
    client: DesktopClient,
    explicit_path: Option<&Path>,
) -> Result<SubscriptionImportPreview, ProviderError> {
    let items = load_client_items(client, explicit_path)?;
    let existing = current_profiles(data)?;
    let repeated = repeated_indexes(&items);
    let rows = items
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
        review_token: client_review_token(client, &items, &existing)?,
        existing_profiles: existing.len(),
        writes_performed: false,
        runtime_ready: false,
    })
}

/// Atomically import reviewed profiles from a local Throne or v2rayN SQLite database.
pub fn apply_client_import(
    data: &Path,
    client: DesktopClient,
    explicit_path: Option<&Path>,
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
    let items = load_client_items(client, explicit_path)?;
    let existing = current_profiles(data)?;
    if client_review_token(client, &items, &existing)? != expected {
        return Err(ProviderError::Conflict);
    }
    let mut repo = if data.join("profiles").exists() {
        SqliteProfiles::open_existing_writable(data)?
    } else {
        SqliteProfiles::open(data)?
    };
    let expected = expected.to_owned();
    let total = items.len();
    let inserted = repo.append_link_batch(move |existing| {
        if client_review_token(client, &items, existing)? != expected {
            return Err(ProviderError::Conflict);
        }
        let mut seen = HashSet::new();
        Ok(items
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
