use crate::providers::{
    dto::{
        LEGACY_MIGRATION_SCHEMA_VERSION, LegacyAppPreviewDto, LegacyGroupPreviewDto,
        LegacyItemStatus, LegacyMigrationCountsDto, LegacyMigrationPreviewDto,
        LegacyProfilePreviewDto, LegacyRulePreviewDto, LegacyWarningDto, MAX_LEGACY_STATE_BYTES,
        ManualAuthInput, ManualConnectionInput, ManualFingerprint, ManualSecurityInput,
        ManualShadowsocksMethod, ManualSshAuthInput, ManualTransportInput, ManualVlessFlow,
    },
    errors::ProviderError,
    models::{
        ApplicationCompatibility, ApplicationGroup, ApplicationGroupId, ApplicationId,
        ApplicationMode, ApplicationPolicy, GroupId, MAX_GROUP_MEMBERS, ManualConnection, Profile,
        ProfileGroup, ProfileId, RouteMatcher, RouteRule, RouteRuleAction, RouteRuleMode,
        RouteRuleScope, RouteRuleSettings, SavedApplication, SavedApplicationGroupPolicy,
        WholeDevicePolicy, parse_route_matcher, validate_group_label,
    },
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

const DOMAIN_TAG: &str = "roxiproxy-legacy-migration-v1";
const LEGACY_NOTE_INCLUDE: &str = "legacy:systemTun.include";
const LEGACY_NOTE_EXCLUDE: &str = "legacy:systemTun.exclude";

struct JsonGuard(Value);

impl Drop for JsonGuard {
    fn drop(&mut self) {
        wipe_json(&mut self.0);
    }
}

fn wipe_json(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe_json),
        Value::Object(map) => map.values_mut().for_each(wipe_json),
        _ => (),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

fn is_hex32(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn resolve_hex32_id(kind: &str, legacy_key: &str) -> String {
    if is_hex32(legacy_key) {
        return legacy_key.to_owned();
    }
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(DOMAIN_TAG.as_bytes());
    ctx.update(b":");
    ctx.update(kind.as_bytes());
    ctx.update(b":");
    ctx.update(legacy_key.as_bytes());
    hex::encode(&ctx.finish().as_ref()[..16])
}

fn legacy_id_hash(legacy_key: &str) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(b"roxiproxy-legacy-id-v1:");
    ctx.update(legacy_key.as_bytes());
    hex::encode(&ctx.finish().as_ref()[..8])
}

pub fn resolve_app_id(legacy_key: &str) -> Result<ApplicationId, ProviderError> {
    if legacy_key.starts_with("desktop:") || legacy_key.starts_with("executable:") {
        ApplicationId::parse(legacy_key)
    } else {
        ApplicationId::parse(&format!("desktop:{legacy_key}"))
    }
}

/// Read-only canonical snapshot of all migration-relevant Core SQLite tables.
#[derive(Debug, Clone)]
pub struct CoreMigrationSnapshot {
    pub schema_version: u32,
    pub profiles: BTreeMap<String, Profile>,
    pub profile_groups: BTreeMap<String, ProfileGroup>,
    pub app_groups: BTreeMap<String, ApplicationGroup>,
    pub app_group_policies: BTreeMap<String, SavedApplicationGroupPolicy>,
    pub applications: BTreeMap<String, SavedApplication>,
    pub whole_device_policy: WholeDevicePolicy,
    pub route_rules_enabled: bool,
    pub route_rule_settings: RouteRuleSettings,
    pub route_rules: BTreeMap<String, RouteRule>,
}

impl CoreMigrationSnapshot {
    pub fn empty() -> Self {
        Self {
            schema_version: 0,
            profiles: BTreeMap::new(),
            profile_groups: BTreeMap::new(),
            app_groups: BTreeMap::new(),
            app_group_policies: BTreeMap::new(),
            applications: BTreeMap::new(),
            whole_device_policy: WholeDevicePolicy::default_disabled(),
            route_rules_enabled: false,
            route_rule_settings: RouteRuleSettings::default_settings(),
            route_rules: BTreeMap::new(),
        }
    }

    pub fn review_token(&self, source_sha256: &str) -> Result<String, ProviderError> {
        self.review_token_for_state(source_sha256, self.schema_version, self.route_rules_enabled)
    }

    pub fn review_token_for_state(
        &self,
        source_sha256: &str,
        schema_version: u32,
        route_rules_enabled: bool,
    ) -> Result<String, ProviderError> {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        let feed = |ctx: &mut ring::digest::Context, bytes: &[u8]| {
            ctx.update(&(bytes.len() as u64).to_be_bytes());
            ctx.update(bytes);
        };
        feed(&mut ctx, DOMAIN_TAG.as_bytes());
        feed(&mut ctx, source_sha256.as_bytes());
        ctx.update(&schema_version.to_be_bytes());

        ctx.update(&(self.profiles.len() as u64).to_be_bytes());
        for (id, p) in &self.profiles {
            let bytes = serde_json::to_vec(&(id, p.revision, &p.spec, p.has_credential))
                .map_err(|_| ProviderError::Storage)?;
            feed(&mut ctx, &bytes);
        }

        ctx.update(&(self.profile_groups.len() as u64).to_be_bytes());
        for (id, g) in &self.profile_groups {
            let members: Vec<&str> = g.members.iter().map(ProfileId::as_str).collect();
            let bytes = serde_json::to_vec(&(id, g.revision, &g.label, members))
                .map_err(|_| ProviderError::Storage)?;
            feed(&mut ctx, &bytes);
        }

        ctx.update(&(self.app_groups.len() as u64).to_be_bytes());
        for (id, g) in &self.app_groups {
            let bytes = serde_json::to_vec(&(id, g.revision, &g.label))
                .map_err(|_| ProviderError::Storage)?;
            feed(&mut ctx, &bytes);
        }

        ctx.update(&(self.app_group_policies.len() as u64).to_be_bytes());
        for (id, gp) in &self.app_group_policies {
            let bytes = serde_json::to_vec(&(
                id,
                gp.revision,
                gp.policy.profile_id.as_ref().map(ProfileId::as_str),
                gp.policy.profile_revision,
                gp.policy.mode.as_str(),
                gp.policy.compatibility.as_str(),
            ))
            .map_err(|_| ProviderError::Storage)?;
            feed(&mut ctx, &bytes);
        }

        ctx.update(&(self.applications.len() as u64).to_be_bytes());
        for (id, app) in &self.applications {
            let policy = app.policy.as_ref().map(|p| {
                (
                    p.profile_id.as_ref().map(ProfileId::as_str),
                    p.profile_revision,
                    p.mode.as_str(),
                    p.compatibility.as_str(),
                )
            });
            let bytes = serde_json::to_vec(&(
                id,
                app.revision,
                &app.label_override,
                app.group_id.as_ref().map(ApplicationGroupId::as_str),
                policy,
            ))
            .map_err(|_| ProviderError::Storage)?;
            feed(&mut ctx, &bytes);
        }

        let wd = &self.whole_device_policy;
        let wd_bytes = serde_json::to_vec(&(
            wd.revision,
            wd.enabled,
            wd.profile_id.as_ref().map(ProfileId::as_str),
            wd.profile_revision,
            wd.lan_bypass,
            wd.allow_ipv6,
            wd.allow_udp,
            wd.allow_quic,
            wd.dns_mode.as_str(),
        ))
        .map_err(|_| ProviderError::Storage)?;
        feed(&mut ctx, &wd_bytes);

        ctx.update(&[u8::from(route_rules_enabled)]);
        let rs_bytes =
            serde_json::to_vec(&self.route_rule_settings).map_err(|_| ProviderError::Storage)?;
        feed(&mut ctx, &rs_bytes);

        ctx.update(&(self.route_rules.len() as u64).to_be_bytes());
        for (id, rule) in &self.route_rules {
            let bytes = serde_json::to_vec(&(id, rule)).map_err(|_| ProviderError::Storage)?;
            feed(&mut ctx, &bytes);
        }

        Ok(hex::encode(ctx.finish().as_ref()))
    }
}

pub struct PlannedProfileCreate {
    pub id: ProfileId,
    pub connection: ManualConnection,
}

impl std::fmt::Debug for PlannedProfileCreate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlannedProfileCreate")
            .field("id", &self.id.as_str())
            .field("connection", &self.connection)
            .finish()
    }
}

#[derive(Debug)]
pub struct PlannedProfileGroupCreate {
    pub id: GroupId,
    pub label: String,
    pub members: Vec<ProfileId>,
}

#[derive(Debug)]
pub struct PlannedAppGroupCreate {
    pub id: ApplicationGroupId,
    pub label: String,
    pub policy: Option<ApplicationPolicy>,
}

#[derive(Debug)]
pub struct PlannedAppCreate {
    pub id: ApplicationId,
    pub label_override: Option<String>,
    pub group_id: Option<ApplicationGroupId>,
    pub policy: Option<ApplicationPolicy>,
}

#[derive(Debug)]
pub struct PlannedWholeDeviceUpdate {
    pub profile_id: ProfileId,
}

#[derive(Debug)]
pub struct PlannedRouteRuleSettingsUpdate {
    pub mode: RouteRuleMode,
    pub iran_bypass: bool,
}

#[derive(Debug)]
pub struct PlannedRouteRuleCreate {
    pub rule: RouteRule,
}

/// Validated, secret-redacting migration plan produced from legacy `state.json`
/// and a read-only `CoreMigrationSnapshot`. Never implements `Serialize`.
pub struct LegacyMigrationPlan {
    pub preview: LegacyMigrationPreviewDto,
    pub profiles: Vec<PlannedProfileCreate>,
    pub profile_groups: Vec<PlannedProfileGroupCreate>,
    pub app_groups: Vec<PlannedAppGroupCreate>,
    pub apps: Vec<PlannedAppCreate>,
    pub whole_device_policy: Option<PlannedWholeDeviceUpdate>,
    pub route_rule_settings: Option<PlannedRouteRuleSettingsUpdate>,
    pub route_rules: Vec<PlannedRouteRuleCreate>,
}

impl std::fmt::Debug for LegacyMigrationPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LegacyMigrationPlan")
            .field("source_sha256", &self.preview.source_sha256)
            .field("counts", &self.preview.counts)
            .field("profiles_to_create", &self.profiles.len())
            .finish()
    }
}

impl LegacyMigrationPlan {
    pub fn total_creates(&self) -> usize {
        self.profiles.len()
            + self.profile_groups.len()
            + self.app_groups.len()
            + self.apps.len()
            + usize::from(self.whole_device_policy.is_some())
            + usize::from(self.route_rule_settings.is_some())
            + self.route_rules.len()
    }

    pub fn from_raw(raw: &[u8], snapshot: &CoreMigrationSnapshot) -> Result<Self, ProviderError> {
        if raw.is_empty() || raw.len() > MAX_LEGACY_STATE_BYTES {
            return Err(ProviderError::InvalidField("legacy_state"));
        }
        let source_sha256 = sha256_hex(raw);
        let parsed = JsonGuard(
            serde_json::from_slice(raw)
                .map_err(|_| ProviderError::InvalidField("legacy_state_json"))?,
        );
        let root = parsed
            .0
            .as_object()
            .ok_or(ProviderError::InvalidField("legacy_state_object"))?;

        let mut warnings = WarningCollector::default();
        let mut counts = LegacyMigrationCountsDto::default();

        let (
            profile_previews,
            planned_profiles,
            available_profiles,
            legacy_to_core_profile,
            profile_group_raw_members,
        ) = parse_and_plan_profiles(root, snapshot, &mut warnings, &mut counts)?;

        let (group_previews, planned_profile_groups, planned_app_groups, available_app_groups) =
            parse_and_plan_groups(
                root,
                snapshot,
                &available_profiles,
                &legacy_to_core_profile,
                &profile_group_raw_members,
                &mut warnings,
                &mut counts,
            )?;

        let (app_previews, planned_apps) = parse_and_plan_apps(
            root,
            snapshot,
            &available_profiles,
            &legacy_to_core_profile,
            &available_app_groups,
            &mut warnings,
            &mut counts,
        )?;

        warn_subscriptions(root, &mut warnings);

        let (rule_previews, planned_wd, planned_rs, planned_rules) = parse_and_plan_system_tun(
            root,
            snapshot,
            &legacy_to_core_profile,
            &mut warnings,
            &mut counts,
        )?;

        let review_token = snapshot.review_token(&source_sha256)?;
        let total_creates = planned_profiles.len()
            + planned_profile_groups.len()
            + planned_app_groups.len()
            + planned_apps.len()
            + usize::from(planned_wd.is_some())
            + usize::from(planned_rs.is_some())
            + planned_rules.len();
        let can_apply = counts.conflicts == 0 && total_creates > 0;

        let preview = LegacyMigrationPreviewDto {
            schema_version: LEGACY_MIGRATION_SCHEMA_VERSION,
            source_sha256,
            source_bytes: raw.len(),
            existing_schema_version: snapshot.schema_version,
            profiles: profile_previews,
            groups: group_previews,
            apps: app_previews,
            rules: rule_previews,
            warnings: warnings.into_vec(),
            counts,
            review_token,
            can_apply,
            writes_performed: false,
            legacy_untouched: true,
            runtime_ready: false,
            execution_authorized: false,
            host_network_mutated: false,
        };

        Ok(Self {
            preview,
            profiles: planned_profiles,
            profile_groups: planned_profile_groups,
            app_groups: planned_app_groups,
            apps: planned_apps,
            whole_device_policy: planned_wd,
            route_rule_settings: planned_rs,
            route_rules: planned_rules,
        })
    }
}

#[derive(Default)]
struct WarningCollector(BTreeMap<(String, String), (usize, String)>);

impl WarningCollector {
    fn add(&mut self, code: &str, scope: &str, message: &str) {
        let entry = self
            .0
            .entry((code.to_owned(), scope.to_owned()))
            .or_insert_with(|| (0, message.to_owned()));
        entry.0 += 1;
    }

    fn into_vec(self) -> Vec<LegacyWarningDto> {
        self.0
            .into_iter()
            .map(|((code, scope), (count, message))| LegacyWarningDto {
                code,
                scope,
                count,
                message,
            })
            .collect()
    }
}

fn record_status(counts: &mut LegacyMigrationCountsDto, status: LegacyItemStatus) {
    match status {
        LegacyItemStatus::Create => counts.create += 1,
        LegacyItemStatus::AlreadyMigrated => counts.already_migrated += 1,
        LegacyItemStatus::UnsupportedNeedsReview => counts.unsupported_needs_review += 1,
        LegacyItemStatus::Conflict => counts.conflicts += 1,
    }
}

fn opt_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

fn opt_nonempty_trimmed<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn opt_port(obj: &Map<String, Value>, key: &str) -> Option<u16> {
    match obj.get(key)? {
        Value::Number(num) => num.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(text) => text.trim().parse::<u16>().ok(),
        _ => None,
    }
    .filter(|port| *port > 0)
}

fn bool_true(obj: &Map<String, Value>, key: &str) -> bool {
    obj.get(key).and_then(Value::as_bool) == Some(true)
}

fn valid_label_or_fallback(raw: Option<&str>, fallback: &str) -> String {
    if let Some(candidate) = raw
        .map(str::trim)
        .filter(|value| !value.is_empty() && validate_group_label(value).is_ok())
    {
        return candidate.to_owned();
    }
    fallback.to_owned()
}

fn parse_fingerprint(raw: Option<&str>) -> Result<Option<ManualFingerprint>, &'static str> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match value.to_ascii_lowercase().as_str() {
        "chrome" => Ok(Some(ManualFingerprint::Chrome)),
        "firefox" => Ok(Some(ManualFingerprint::Firefox)),
        "safari" => Ok(Some(ManualFingerprint::Safari)),
        _ => Err("unsupported_tls_fingerprint"),
    }
}

fn parse_alpn(value: Option<&Value>) -> Result<Option<Vec<String>>, &'static str> {
    let Some(raw) = value else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let arr = raw.as_array().ok_or("invalid_legacy_profile_config")?;
    if arr.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map(str::trim)
            .ok_or("invalid_legacy_profile_config")?;
        if !matches!(s, "h2" | "http/1.1") {
            return Err("unsupported_alpn");
        }
        out.push(s.to_owned());
    }
    Ok(Some(out))
}

fn parse_vless_flow(raw: Option<&str>) -> Result<Option<ManualVlessFlow>, &'static str> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match value {
        "xtls-rprx-vision" | "vision" => Ok(Some(ManualVlessFlow::Vision)),
        _ => Err("unsupported_vless_flow"),
    }
}

fn parse_shadowsocks_method(raw: &str) -> Result<ManualShadowsocksMethod, &'static str> {
    match raw.trim() {
        "aes-128-gcm" => Ok(ManualShadowsocksMethod::Aes128Gcm),
        "aes-256-gcm" => Ok(ManualShadowsocksMethod::Aes256Gcm),
        "chacha20-ietf-poly1305" => Ok(ManualShadowsocksMethod::Chacha20IetfPoly1305),
        _ => Err("unsupported_shadowsocks_method"),
    }
}

fn header_host(headers: Option<&Map<String, Value>>) -> Option<String> {
    let map = headers?;
    for (k, v) in map {
        if k.eq_ignore_ascii_case("host") {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s.to_owned());
            }
            if let Some(s) = v
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(s.to_owned());
            }
        }
    }
    None
}

enum ProfileConversion {
    Converted(Box<ManualConnection>),
    Unsupported(&'static str),
}

fn convert_legacy_profile(entry: &Map<String, Value>, fallback_label: &str) -> ProfileConversion {
    let engine_name = match opt_nonempty_trimmed(entry, "engine") {
        Some(value) => value,
        None => return ProfileConversion::Unsupported("invalid_legacy_profile_config"),
    };
    let Some(config) = entry.get("config").and_then(Value::as_object) else {
        return ProfileConversion::Unsupported("invalid_legacy_profile_config");
    };
    let label = valid_label_or_fallback(opt_str(entry, "name"), fallback_label);

    let input = match engine_name {
        "sing-box" => build_singbox_input(config, label),
        "xray" => build_xray_input(config, label),
        "ssh" => build_ssh_input(config, label),
        _ => return ProfileConversion::Unsupported("unsupported_engine"),
    };

    let input = match input {
        Ok(input) => input,
        Err(reason) => return ProfileConversion::Unsupported(reason),
    };

    match ManualConnection::from_input(input) {
        Ok(connection) => ProfileConversion::Converted(Box::new(connection)),
        Err(_) => ProfileConversion::Unsupported("invalid_legacy_profile_config"),
    }
}

fn build_ssh_input(
    config: &Map<String, Value>,
    label: String,
) -> Result<ManualConnectionInput, &'static str> {
    if opt_nonempty_trimmed(config, "detour").is_some()
        || opt_nonempty_trimmed(config, "domain_resolver").is_some()
    {
        return Err("chained_outbound_not_supported");
    }
    let host_key = opt_nonempty_trimmed(config, "host_key").or_else(|| {
        config
            .get("host_key")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });
    let Some(host_key) = host_key.filter(|k| k.starts_with("ssh-ed25519 ")) else {
        return Err("ssh_missing_pinned_host_key");
    };
    let host = opt_nonempty_trimmed(config, "server").ok_or("invalid_legacy_profile_config")?;
    let port = opt_port(config, "server_port").ok_or("invalid_legacy_profile_config")?;
    let username = opt_nonempty_trimmed(config, "user").ok_or("invalid_legacy_profile_config")?;
    let Some(private_key_path) = opt_nonempty_trimmed(config, "private_key_path") else {
        return Err("ssh_missing_private_key_path");
    };
    Ok(ManualConnectionInput {
        schema_version: 1,
        label,
        engine: crate::providers::models::EngineId::OpenSsh,
        protocol: crate::providers::models::Protocol::Ssh,
        host: host.to_owned(),
        port,
        transport: ManualTransportInput::Tcp,
        security: ManualSecurityInput::None,
        auth: ManualAuthInput::Ssh {
            username: username.to_owned(),
            host_key: host_key.to_owned(),
            authentication: ManualSshAuthInput::PrivateKey {
                path: private_key_path.to_owned(),
            },
        },
    })
}

pub(crate) fn build_singbox_input(
    config: &Map<String, Value>,
    label: String,
) -> Result<ManualConnectionInput, &'static str> {
    if opt_nonempty_trimmed(config, "detour").is_some()
        || opt_nonempty_trimmed(config, "domain_resolver").is_some()
    {
        return Err("chained_outbound_not_supported");
    }
    let outbound_type =
        opt_nonempty_trimmed(config, "type").ok_or("invalid_legacy_profile_config")?;
    if outbound_type == "ssh" {
        return build_ssh_input(config, label);
    }
    if matches!(
        outbound_type,
        "hysteria" | "hysteria2" | "tuic" | "anytls" | "wireguard" | "shadowtls" | "tor"
    ) {
        return Err("unsupported_protocol");
    }
    let host = opt_nonempty_trimmed(config, "server").ok_or("invalid_legacy_profile_config")?;
    let port = opt_port(config, "server_port").ok_or("invalid_legacy_profile_config")?;

    if outbound_type == "socks" {
        let version = config.get("version").and_then(|v| {
            v.as_str()
                .map(str::to_owned)
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        });
        if version.as_deref().is_some_and(|v| v != "5") {
            return Err("unsupported_protocol");
        }
        let auth = parse_basic_auth(config)?;
        return Ok(ManualConnectionInput {
            schema_version: 1,
            label,
            engine: crate::providers::models::EngineId::Native,
            protocol: crate::providers::models::Protocol::Socks5,
            host: host.to_owned(),
            port,
            transport: ManualTransportInput::Tcp,
            security: ManualSecurityInput::None,
            auth,
        });
    }

    if outbound_type == "http" {
        let auth = parse_basic_auth(config)?;
        let tls_obj = config.get("tls").and_then(Value::as_object);
        let (protocol, security) = if let Some(tls) = tls_obj.filter(|t| bool_true(t, "enabled")) {
            if bool_true(tls, "insecure") {
                return Err("insecure_tls_refused");
            }
            let server_name = opt_nonempty_trimmed(tls, "server_name")
                .unwrap_or(host)
                .to_owned();
            (
                crate::providers::models::Protocol::Https,
                ManualSecurityInput::Tls {
                    server_name,
                    alpn: None,
                    fingerprint: None,
                },
            )
        } else {
            (
                crate::providers::models::Protocol::Http,
                ManualSecurityInput::None,
            )
        };
        return Ok(ManualConnectionInput {
            schema_version: 1,
            label,
            engine: crate::providers::models::EngineId::Native,
            protocol,
            host: host.to_owned(),
            port,
            transport: ManualTransportInput::Tcp,
            security,
            auth,
        });
    }

    let (protocol, auth) = match outbound_type {
        "vless" => {
            if let Some(enc) = opt_nonempty_trimmed(config, "encryption")
                && enc != "none"
            {
                return Err("unsupported_protocol");
            }
            let uuid =
                opt_nonempty_trimmed(config, "uuid").ok_or("invalid_legacy_profile_config")?;
            let flow = parse_vless_flow(opt_nonempty_trimmed(config, "flow"))?;
            (
                crate::providers::models::Protocol::Vless,
                ManualAuthInput::Vless {
                    uuid: uuid.to_owned(),
                    flow,
                    encryption: None,
                },
            )
        }
        "vmess" => {
            let uuid =
                opt_nonempty_trimmed(config, "uuid").ok_or("invalid_legacy_profile_config")?;
            (
                crate::providers::models::Protocol::Vmess,
                ManualAuthInput::Vmess {
                    uuid: uuid.to_owned(),
                },
            )
        }
        "trojan" => {
            let password = opt_str(config, "password").ok_or("invalid_legacy_profile_config")?;
            (
                crate::providers::models::Protocol::Trojan,
                ManualAuthInput::Trojan {
                    password: password.to_owned(),
                },
            )
        }
        "shadowsocks" => {
            if opt_nonempty_trimmed(config, "plugin").is_some() {
                return Err("unsupported_shadowsocks_plugin");
            }
            let method = parse_shadowsocks_method(
                opt_nonempty_trimmed(config, "method").ok_or("invalid_legacy_profile_config")?,
            )?;
            let password = opt_str(config, "password").ok_or("invalid_legacy_profile_config")?;
            (
                crate::providers::models::Protocol::Shadowsocks,
                ManualAuthInput::Shadowsocks {
                    method,
                    password: password.to_owned(),
                },
            )
        }
        _ => return Err("unsupported_protocol"),
    };

    let transport = match config.get("transport").and_then(Value::as_object) {
        None => ManualTransportInput::Tcp,
        Some(tr) => match opt_nonempty_trimmed(tr, "type").unwrap_or("tcp") {
            "tcp" | "raw" => ManualTransportInput::Tcp,
            "ws" => ManualTransportInput::Websocket {
                path: opt_nonempty_trimmed(tr, "path").unwrap_or("/").to_owned(),
                host: header_host(tr.get("headers").and_then(Value::as_object)),
            },
            "grpc" => ManualTransportInput::Grpc {
                service_name: opt_nonempty_trimmed(tr, "service_name")
                    .ok_or("invalid_legacy_profile_config")?
                    .to_owned(),
            },
            _ => return Err("unsupported_transport"),
        },
    };

    let security = match config.get("tls").and_then(Value::as_object) {
        Some(tls) if bool_true(tls, "enabled") => {
            if bool_true(tls, "insecure") {
                return Err("insecure_tls_refused");
            }
            let server_name = opt_nonempty_trimmed(tls, "server_name")
                .unwrap_or(host)
                .to_owned();
            let utls_fp = tls
                .get("utls")
                .and_then(Value::as_object)
                .filter(|u| bool_true(u, "enabled"))
                .and_then(|u| opt_nonempty_trimmed(u, "fingerprint"));
            if let Some(reality) = tls
                .get("reality")
                .and_then(Value::as_object)
                .filter(|r| bool_true(r, "enabled"))
            {
                let public_key = opt_nonempty_trimmed(reality, "public_key")
                    .ok_or("invalid_legacy_profile_config")?
                    .to_owned();
                let short_id = opt_nonempty_trimmed(reality, "short_id")
                    .unwrap_or("")
                    .to_owned();
                let fingerprint = parse_fingerprint(utls_fp)?.unwrap_or(ManualFingerprint::Chrome);
                ManualSecurityInput::Reality {
                    server_name,
                    public_key,
                    short_id,
                    fingerprint,
                }
            } else {
                let alpn = parse_alpn(tls.get("alpn"))?;
                let fingerprint = parse_fingerprint(utls_fp)?;
                ManualSecurityInput::Tls {
                    server_name,
                    alpn,
                    fingerprint,
                }
            }
        }
        _ => ManualSecurityInput::None,
    };

    Ok(ManualConnectionInput {
        schema_version: 1,
        label,
        engine: crate::providers::models::EngineId::SingBox,
        protocol,
        host: host.to_owned(),
        port,
        transport,
        security,
        auth,
    })
}

fn parse_basic_auth(config: &Map<String, Value>) -> Result<ManualAuthInput, &'static str> {
    match (opt_str(config, "username"), opt_str(config, "password")) {
        (None, None) => Ok(ManualAuthInput::None),
        (Some(username), Some(password)) => Ok(ManualAuthInput::Password {
            username: username.to_owned(),
            password: password.to_owned(),
        }),
        _ => Err("invalid_legacy_profile_config"),
    }
}

fn build_xray_input(
    config: &Map<String, Value>,
    label: String,
) -> Result<ManualConnectionInput, &'static str> {
    if config
        .get("proxySettings")
        .is_some_and(|v| !v.is_null() && v.as_object().is_some_and(|m| !m.is_empty()))
    {
        return Err("chained_outbound_not_supported");
    }
    let stream = config.get("streamSettings").and_then(Value::as_object);
    if stream
        .and_then(|s| s.get("sockopt"))
        .and_then(Value::as_object)
        .and_then(|so| opt_nonempty_trimmed(so, "dialerProxy"))
        .is_some()
    {
        return Err("chained_outbound_not_supported");
    }
    let protocol_name =
        opt_nonempty_trimmed(config, "protocol").ok_or("invalid_legacy_profile_config")?;
    let settings = config
        .get("settings")
        .and_then(Value::as_object)
        .ok_or("invalid_legacy_profile_config")?;

    let (protocol, host, port, auth) = match protocol_name {
        "vless" => {
            let (server_obj, user_obj) = match settings
                .get("vnext")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_object)
            {
                Some(vnext) => {
                    let user = vnext
                        .get("users")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_object)
                        .ok_or("invalid_legacy_profile_config")?;
                    (vnext, user)
                }
                None => (settings, settings),
            };
            let host = opt_nonempty_trimmed(server_obj, "address")
                .ok_or("invalid_legacy_profile_config")?;
            let port = opt_port(server_obj, "port").ok_or("invalid_legacy_profile_config")?;
            let uuid =
                opt_nonempty_trimmed(user_obj, "id").ok_or("invalid_legacy_profile_config")?;
            let flow = parse_vless_flow(opt_nonempty_trimmed(user_obj, "flow"))?;
            let encryption = opt_nonempty_trimmed(user_obj, "encryption")
                .filter(|value| *value != "none")
                .map(str::to_owned);
            (
                crate::providers::models::Protocol::Vless,
                host,
                port,
                ManualAuthInput::Vless {
                    uuid: uuid.to_owned(),
                    flow,
                    encryption,
                },
            )
        }
        "vmess" => {
            let (server_obj, user_obj) = match settings
                .get("vnext")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_object)
            {
                Some(vnext) => {
                    let user = vnext
                        .get("users")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_object)
                        .ok_or("invalid_legacy_profile_config")?;
                    (vnext, user)
                }
                None => (settings, settings),
            };
            let host = opt_nonempty_trimmed(server_obj, "address")
                .ok_or("invalid_legacy_profile_config")?;
            let port = opt_port(server_obj, "port").ok_or("invalid_legacy_profile_config")?;
            let uuid =
                opt_nonempty_trimmed(user_obj, "id").ok_or("invalid_legacy_profile_config")?;
            (
                crate::providers::models::Protocol::Vmess,
                host,
                port,
                ManualAuthInput::Vmess {
                    uuid: uuid.to_owned(),
                },
            )
        }
        "trojan" => {
            let server_obj = settings
                .get("servers")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_object)
                .unwrap_or(settings);
            let host = opt_nonempty_trimmed(server_obj, "address")
                .ok_or("invalid_legacy_profile_config")?;
            let port = opt_port(server_obj, "port").ok_or("invalid_legacy_profile_config")?;
            let password =
                opt_str(server_obj, "password").ok_or("invalid_legacy_profile_config")?;
            (
                crate::providers::models::Protocol::Trojan,
                host,
                port,
                ManualAuthInput::Trojan {
                    password: password.to_owned(),
                },
            )
        }
        "shadowsocks" => {
            let server_obj = settings
                .get("servers")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_object)
                .unwrap_or(settings);
            let host = opt_nonempty_trimmed(server_obj, "address")
                .ok_or("invalid_legacy_profile_config")?;
            let port = opt_port(server_obj, "port").ok_or("invalid_legacy_profile_config")?;
            let method = parse_shadowsocks_method(
                opt_nonempty_trimmed(server_obj, "method")
                    .ok_or("invalid_legacy_profile_config")?,
            )?;
            let password =
                opt_str(server_obj, "password").ok_or("invalid_legacy_profile_config")?;
            (
                crate::providers::models::Protocol::Shadowsocks,
                host,
                port,
                ManualAuthInput::Shadowsocks {
                    method,
                    password: password.to_owned(),
                },
            )
        }
        _ => return Err("unsupported_protocol"),
    };

    let transport = match stream.and_then(|s| opt_nonempty_trimmed(s, "network")) {
        None | Some("tcp") | Some("raw") => ManualTransportInput::Tcp,
        Some("ws") => {
            let ws = stream
                .and_then(|s| s.get("wsSettings"))
                .and_then(Value::as_object);
            let path = ws
                .and_then(|w| opt_nonempty_trimmed(w, "path"))
                .unwrap_or("/")
                .to_owned();
            let ws_host = ws
                .and_then(|w| opt_nonempty_trimmed(w, "host").map(str::to_owned))
                .or_else(|| {
                    ws.and_then(|w| header_host(w.get("headers").and_then(Value::as_object)))
                });
            ManualTransportInput::Websocket {
                path,
                host: ws_host,
            }
        }
        Some("grpc") => {
            let grpc = stream
                .and_then(|s| s.get("grpcSettings"))
                .and_then(Value::as_object)
                .ok_or("invalid_legacy_profile_config")?;
            ManualTransportInput::Grpc {
                service_name: opt_nonempty_trimmed(grpc, "serviceName")
                    .ok_or("invalid_legacy_profile_config")?
                    .to_owned(),
            }
        }
        Some(_) => return Err("unsupported_transport"),
    };

    let security = match stream.and_then(|s| opt_nonempty_trimmed(s, "security")) {
        None | Some("none") => ManualSecurityInput::None,
        Some("tls") => {
            let tls = stream
                .and_then(|s| s.get("tlsSettings"))
                .and_then(Value::as_object);
            if tls.is_some_and(|t| bool_true(t, "allowInsecure")) {
                return Err("insecure_tls_refused");
            }
            let server_name = tls
                .and_then(|t| opt_nonempty_trimmed(t, "serverName"))
                .unwrap_or(host)
                .to_owned();
            let alpn = parse_alpn(tls.and_then(|t| t.get("alpn")))?;
            let fingerprint =
                parse_fingerprint(tls.and_then(|t| opt_nonempty_trimmed(t, "fingerprint")))?;
            ManualSecurityInput::Tls {
                server_name,
                alpn,
                fingerprint,
            }
        }
        Some("reality") => {
            let reality = stream
                .and_then(|s| s.get("realitySettings"))
                .and_then(Value::as_object)
                .ok_or("invalid_legacy_profile_config")?;
            let server_name = opt_nonempty_trimmed(reality, "serverName")
                .unwrap_or(host)
                .to_owned();
            let public_key = opt_nonempty_trimmed(reality, "publicKey")
                .ok_or("invalid_legacy_profile_config")?
                .to_owned();
            let short_id = opt_nonempty_trimmed(reality, "shortId")
                .unwrap_or("")
                .to_owned();
            let fingerprint = parse_fingerprint(opt_nonempty_trimmed(reality, "fingerprint"))?
                .unwrap_or(ManualFingerprint::Chrome);
            ManualSecurityInput::Reality {
                server_name,
                public_key,
                short_id,
                fingerprint,
            }
        }
        Some(_) => return Err("unsupported_security"),
    };

    Ok(ManualConnectionInput {
        schema_version: 1,
        label,
        engine: crate::providers::models::EngineId::Xray,
        protocol,
        host: host.to_owned(),
        port,
        transport,
        security,
        auth,
    })
}

#[allow(clippy::type_complexity)]
fn parse_and_plan_profiles(
    root: &Map<String, Value>,
    snapshot: &CoreMigrationSnapshot,
    warnings: &mut WarningCollector,
    counts: &mut LegacyMigrationCountsDto,
) -> Result<
    (
        Vec<LegacyProfilePreviewDto>,
        Vec<PlannedProfileCreate>,
        BTreeSet<String>,
        BTreeMap<String, ProfileId>,
        BTreeMap<String, Vec<String>>,
    ),
    ProviderError,
> {
    let mut previews = Vec::new();
    let mut planned = Vec::new();
    let mut available_profiles = BTreeSet::new();
    let mut legacy_to_core = BTreeMap::new();
    let mut group_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut seen_ids = BTreeSet::new();

    let Some(profiles_map) = root.get("profiles").and_then(Value::as_object) else {
        return Ok((
            previews,
            planned,
            available_profiles,
            legacy_to_core,
            group_members,
        ));
    };

    for (legacy_key, raw_entry) in profiles_map {
        let profile_id_str = resolve_hex32_id("profile", legacy_key);
        let id_hash = legacy_id_hash(legacy_key);
        if !seen_ids.insert(profile_id_str.clone()) {
            let status = LegacyItemStatus::Conflict;
            record_status(counts, status);
            previews.push(LegacyProfilePreviewDto {
                legacy_id_hash: id_hash,
                profile_id: profile_id_str,
                label: "collision".to_owned(),
                engine: None,
                protocol: None,
                host: None,
                port: None,
                transport: None,
                security: None,
                has_credential: false,
                vless_encryption: false,
                status,
                reason: Some("profile_id_collision".to_owned()),
            });
            continue;
        }
        let Some(entry) = raw_entry.as_object() else {
            let status = LegacyItemStatus::UnsupportedNeedsReview;
            record_status(counts, status);
            warnings.add(
                "invalid_legacy_profile_config",
                "profiles",
                "One or more legacy profiles are malformed and were skipped.",
            );
            previews.push(LegacyProfilePreviewDto {
                legacy_id_hash: id_hash,
                profile_id: profile_id_str,
                label: "invalid".to_owned(),
                engine: None,
                protocol: None,
                host: None,
                port: None,
                transport: None,
                security: None,
                has_credential: false,
                vless_encryption: false,
                status,
                reason: Some("invalid_legacy_profile_config".to_owned()),
            });
            continue;
        };

        let fallback_label = format!("legacy-{}", &id_hash[..8]);
        let conversion = convert_legacy_profile(entry, &fallback_label);
        match conversion {
            ProfileConversion::Unsupported(reason) => {
                let status = LegacyItemStatus::UnsupportedNeedsReview;
                record_status(counts, status);
                warnings.add(
                    reason,
                    "profiles",
                    "Legacy profile requires review and was not scheduled for migration.",
                );
                previews.push(LegacyProfilePreviewDto {
                    legacy_id_hash: id_hash,
                    profile_id: profile_id_str,
                    label: valid_label_or_fallback(opt_str(entry, "name"), &fallback_label),
                    engine: None,
                    protocol: None,
                    host: None,
                    port: None,
                    transport: None,
                    security: None,
                    has_credential: false,
                    vless_encryption: false,
                    status,
                    reason: Some(reason.to_owned()),
                });
            }
            ProfileConversion::Converted(connection) => {
                let parsed_id = ProfileId::parse(&profile_id_str)?;
                let has_credential = connection.credential.is_some();
                let vless_encryption = connection.vless_encryption;
                let spec = connection.spec.clone();
                let (status, reason) = match snapshot.profiles.get(&profile_id_str) {
                    Some(existing)
                        if existing.spec == spec && existing.has_credential == has_credential =>
                    {
                        (LegacyItemStatus::AlreadyMigrated, None)
                    }
                    Some(_) => (
                        LegacyItemStatus::Conflict,
                        Some("profile_id_conflict".to_owned()),
                    ),
                    None => (LegacyItemStatus::Create, None),
                };
                record_status(counts, status);
                if status != LegacyItemStatus::Conflict {
                    available_profiles.insert(profile_id_str.clone());
                    legacy_to_core.insert(legacy_key.clone(), parsed_id.clone());
                    if let Some(group_key) = opt_nonempty_trimmed(entry, "group") {
                        group_members
                            .entry(group_key.to_owned())
                            .or_default()
                            .push(profile_id_str.clone());
                    }
                }
                if status == LegacyItemStatus::Create {
                    planned.push(PlannedProfileCreate {
                        id: parsed_id,
                        connection: *connection,
                    });
                }
                previews.push(LegacyProfilePreviewDto {
                    legacy_id_hash: id_hash,
                    profile_id: profile_id_str,
                    label: spec.label,
                    engine: Some(spec.engine),
                    protocol: Some(spec.protocol),
                    host: Some(spec.host),
                    port: Some(spec.port),
                    transport: Some(spec.transport),
                    security: Some(spec.security),
                    has_credential,
                    vless_encryption,
                    status,
                    reason,
                });
            }
        }
    }

    Ok((
        previews,
        planned,
        available_profiles,
        legacy_to_core,
        group_members,
    ))
}

fn parse_electron(value: Option<&Value>) -> ApplicationCompatibility {
    match value {
        Some(Value::Bool(true)) => ApplicationCompatibility::Electron,
        Some(Value::Bool(false)) => ApplicationCompatibility::Standard,
        Some(Value::String(s)) if s == "auto" => ApplicationCompatibility::Auto,
        _ => ApplicationCompatibility::Auto,
    }
}

#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn parse_and_plan_groups(
    root: &Map<String, Value>,
    snapshot: &CoreMigrationSnapshot,
    available_profiles: &BTreeSet<String>,
    legacy_to_core_profile: &BTreeMap<String, ProfileId>,
    raw_members_by_group: &BTreeMap<String, Vec<String>>,
    warnings: &mut WarningCollector,
    counts: &mut LegacyMigrationCountsDto,
) -> Result<
    (
        Vec<LegacyGroupPreviewDto>,
        Vec<PlannedProfileGroupCreate>,
        Vec<PlannedAppGroupCreate>,
        BTreeMap<String, ApplicationGroupId>,
    ),
    ProviderError,
> {
    let mut previews = Vec::new();
    let mut planned_profile_groups = Vec::new();
    let mut planned_app_groups = Vec::new();
    let mut available_app_groups = BTreeMap::new();

    let groups_obj = root.get("groups").and_then(Value::as_object);
    let app_group_settings = root.get("appGroupSettings").and_then(Value::as_object);

    if let Some(pg_map) = groups_obj
        .and_then(|g| g.get("profiles"))
        .and_then(Value::as_object)
    {
        for (legacy_gid, raw_label) in pg_map {
            let group_id_str = resolve_hex32_id("profile_group", legacy_gid);
            let Some(label_str) = raw_label
                .as_str()
                .map(str::trim)
                .filter(|s| validate_group_label(s).is_ok())
            else {
                let status = LegacyItemStatus::UnsupportedNeedsReview;
                record_status(counts, status);
                warnings.add(
                    "invalid_legacy_group",
                    "profile_groups",
                    "Legacy profile group label is invalid and was skipped.",
                );
                previews.push(LegacyGroupPreviewDto {
                    kind: "profile_group".to_owned(),
                    group_id: group_id_str,
                    label: "invalid".to_owned(),
                    member_count: 0,
                    skipped_member_count: 0,
                    policy_profile_id: None,
                    policy_mode: None,
                    policy_compatibility: None,
                    status,
                    reason: Some("invalid_label".to_owned()),
                });
                continue;
            };

            let mut member_ids: Vec<String> = raw_members_by_group
                .get(legacy_gid)
                .cloned()
                .unwrap_or_default();
            member_ids.sort();
            member_ids.dedup();
            let valid_member_ids: Vec<String> = member_ids
                .iter()
                .filter(|pid| available_profiles.contains(*pid))
                .cloned()
                .collect();
            let skipped = count_total_raw_group_members(root, legacy_gid, &valid_member_ids);
            if skipped > 0 {
                warnings.add(
                    "group_member_not_migrated",
                    "profile_groups",
                    "One or more legacy profile group members could not be migrated.",
                );
            }
            if valid_member_ids.len() > MAX_GROUP_MEMBERS {
                let status = LegacyItemStatus::Conflict;
                record_status(counts, status);
                previews.push(LegacyGroupPreviewDto {
                    kind: "profile_group".to_owned(),
                    group_id: group_id_str,
                    label: label_str.to_owned(),
                    member_count: valid_member_ids.len(),
                    skipped_member_count: skipped,
                    policy_profile_id: None,
                    policy_mode: None,
                    policy_compatibility: None,
                    status,
                    reason: Some("group_member_capacity_exceeded".to_owned()),
                });
                continue;
            }
            let parsed_members: Vec<ProfileId> = valid_member_ids
                .iter()
                .map(|pid| ProfileId::parse(pid))
                .collect::<Result<Vec<_>, _>>()?;

            let (status, reason) = match snapshot.profile_groups.get(&group_id_str) {
                Some(existing)
                    if existing.label == label_str && existing.members == parsed_members =>
                {
                    (LegacyItemStatus::AlreadyMigrated, None)
                }
                Some(_) => (
                    LegacyItemStatus::Conflict,
                    Some("profile_group_conflict".to_owned()),
                ),
                None => (LegacyItemStatus::Create, None),
            };
            record_status(counts, status);
            if status == LegacyItemStatus::Create {
                planned_profile_groups.push(PlannedProfileGroupCreate {
                    id: GroupId::parse(&group_id_str)?,
                    label: label_str.to_owned(),
                    members: parsed_members.clone(),
                });
            }
            previews.push(LegacyGroupPreviewDto {
                kind: "profile_group".to_owned(),
                group_id: group_id_str,
                label: label_str.to_owned(),
                member_count: parsed_members.len(),
                skipped_member_count: skipped,
                policy_profile_id: None,
                policy_mode: None,
                policy_compatibility: None,
                status,
                reason,
            });
        }
    }

    if let Some(ag_map) = groups_obj
        .and_then(|g| g.get("apps"))
        .and_then(Value::as_object)
    {
        for (legacy_gid, raw_label) in ag_map {
            let group_id_str = resolve_hex32_id("app_group", legacy_gid);
            let Some(label_str) = raw_label
                .as_str()
                .map(str::trim)
                .filter(|s| validate_group_label(s).is_ok())
            else {
                let status = LegacyItemStatus::UnsupportedNeedsReview;
                record_status(counts, status);
                warnings.add(
                    "invalid_legacy_group",
                    "app_groups",
                    "Legacy application group label is invalid and was skipped.",
                );
                previews.push(LegacyGroupPreviewDto {
                    kind: "app_group".to_owned(),
                    group_id: group_id_str,
                    label: "invalid".to_owned(),
                    member_count: 0,
                    skipped_member_count: 0,
                    policy_profile_id: None,
                    policy_mode: None,
                    policy_compatibility: None,
                    status,
                    reason: Some("invalid_label".to_owned()),
                });
                continue;
            };

            let policy = if let Some(setting) = app_group_settings
                .and_then(|m| m.get(legacy_gid))
                .and_then(Value::as_object)
            {
                if let Some(profile_key) = opt_nonempty_trimmed(setting, "profile") {
                    if let Some(mapped_pid) = legacy_to_core_profile.get(profile_key) {
                        Some(ApplicationPolicy {
                            profile_id: Some(mapped_pid.clone()),
                            profile_revision: Some(1),
                            mode: ApplicationMode::ApplicationProxy,
                            compatibility: parse_electron(setting.get("electron")),
                        })
                    } else {
                        warnings.add(
                            "referenced_profile_not_migrated",
                            "app_groups",
                            "Legacy app group references a profile that was not migrated; policy left unset.",
                        );
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let (status, reason) = match snapshot.app_groups.get(&group_id_str) {
                Some(existing) => {
                    let existing_policy = snapshot
                        .app_group_policies
                        .get(&group_id_str)
                        .map(|gp| &gp.policy);
                    if existing.label == label_str
                        && policies_match_without_revision(existing_policy, policy.as_ref())
                    {
                        (LegacyItemStatus::AlreadyMigrated, None)
                    } else {
                        (
                            LegacyItemStatus::Conflict,
                            Some("app_group_conflict".to_owned()),
                        )
                    }
                }
                None => (LegacyItemStatus::Create, None),
            };
            record_status(counts, status);
            let parsed_gid = ApplicationGroupId::parse(&group_id_str)?;
            if status != LegacyItemStatus::Conflict {
                available_app_groups.insert(legacy_gid.clone(), parsed_gid.clone());
            }
            if status == LegacyItemStatus::Create {
                planned_app_groups.push(PlannedAppGroupCreate {
                    id: parsed_gid,
                    label: label_str.to_owned(),
                    policy: policy.clone(),
                });
            }
            previews.push(LegacyGroupPreviewDto {
                kind: "app_group".to_owned(),
                group_id: group_id_str,
                label: label_str.to_owned(),
                member_count: 0,
                skipped_member_count: 0,
                policy_profile_id: policy
                    .as_ref()
                    .and_then(|p| p.profile_id.as_ref().map(|id| id.as_str().to_owned())),
                policy_mode: policy.as_ref().map(|p| p.mode),
                policy_compatibility: policy.as_ref().map(|p| p.compatibility),
                status,
                reason,
            });
        }
    }

    if let Some(settings_map) = app_group_settings {
        let defined_groups = groups_obj
            .and_then(|g| g.get("apps"))
            .and_then(Value::as_object);
        for legacy_gid in settings_map.keys() {
            if !defined_groups.is_some_and(|m| m.contains_key(legacy_gid)) {
                warnings.add(
                    "orphan_app_group_settings",
                    "app_groups",
                    "Legacy app group settings without a matching group definition were skipped.",
                );
            }
        }
    }

    Ok((
        previews,
        planned_profile_groups,
        planned_app_groups,
        available_app_groups,
    ))
}

fn count_total_raw_group_members(
    root: &Map<String, Value>,
    legacy_gid: &str,
    valid_member_ids: &[String],
) -> usize {
    let Some(profiles_map) = root.get("profiles").and_then(Value::as_object) else {
        return 0;
    };
    let total = profiles_map
        .values()
        .filter_map(Value::as_object)
        .filter(|entry| opt_nonempty_trimmed(entry, "group") == Some(legacy_gid))
        .count();
    total.saturating_sub(valid_member_ids.len())
}

fn policies_match_without_revision(
    left: Option<&ApplicationPolicy>,
    right: Option<&ApplicationPolicy>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(l), Some(r)) => {
            l.profile_id == r.profile_id && l.mode == r.mode && l.compatibility == r.compatibility
        }
        _ => false,
    }
}

#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn parse_and_plan_apps(
    root: &Map<String, Value>,
    snapshot: &CoreMigrationSnapshot,
    available_profiles: &BTreeSet<String>,
    legacy_to_core_profile: &BTreeMap<String, ProfileId>,
    available_app_groups: &BTreeMap<String, ApplicationGroupId>,
    warnings: &mut WarningCollector,
    counts: &mut LegacyMigrationCountsDto,
) -> Result<(Vec<LegacyAppPreviewDto>, Vec<PlannedAppCreate>), ProviderError> {
    let mut previews = Vec::new();
    let mut planned = Vec::new();
    let Some(apps_map) = root.get("apps").and_then(Value::as_object) else {
        return Ok((previews, planned));
    };

    let mut seen_app_ids = BTreeSet::new();
    for (legacy_key, raw_entry) in apps_map {
        let Ok(app_id) = resolve_app_id(legacy_key) else {
            let status = LegacyItemStatus::UnsupportedNeedsReview;
            record_status(counts, status);
            warnings.add(
                "invalid_legacy_app_id",
                "apps",
                "Legacy application identifier is invalid and was skipped.",
            );
            previews.push(LegacyAppPreviewDto {
                app_id: "invalid".to_owned(),
                label_override: None,
                group_id: None,
                policy_profile_id: None,
                policy_mode: None,
                policy_compatibility: None,
                has_legacy_system_rule: false,
                status,
                reason: Some("invalid_legacy_app_id".to_owned()),
            });
            continue;
        };
        let app_id_str = app_id.as_str().to_owned();
        if !seen_app_ids.insert(app_id_str.clone()) {
            let status = LegacyItemStatus::Conflict;
            record_status(counts, status);
            previews.push(LegacyAppPreviewDto {
                app_id: app_id_str,
                label_override: None,
                group_id: None,
                policy_profile_id: None,
                policy_mode: None,
                policy_compatibility: None,
                has_legacy_system_rule: false,
                status,
                reason: Some("application_id_collision".to_owned()),
            });
            continue;
        }
        let Some(entry) = raw_entry.as_object() else {
            let status = LegacyItemStatus::UnsupportedNeedsReview;
            record_status(counts, status);
            warnings.add(
                "invalid_legacy_app",
                "apps",
                "Malformed legacy application record was skipped.",
            );
            previews.push(LegacyAppPreviewDto {
                app_id: app_id_str,
                label_override: None,
                group_id: None,
                policy_profile_id: None,
                policy_mode: None,
                policy_compatibility: None,
                has_legacy_system_rule: false,
                status,
                reason: Some("invalid_legacy_app".to_owned()),
            });
            continue;
        };

        let label_override = opt_str(entry, "label")
            .map(str::trim)
            .filter(|s| !s.is_empty() && validate_group_label(s).is_ok())
            .map(str::to_owned);

        let group_id = match opt_nonempty_trimmed(entry, "group") {
            Some(gid) => match available_app_groups.get(gid) {
                Some(mapped) => Some(mapped.clone()),
                None => {
                    warnings.add(
                        "referenced_app_group_missing",
                        "apps",
                        "Legacy application referenced a missing or conflicting group; group left unset.",
                    );
                    None
                }
            },
            None => None,
        };

        let has_legacy_system_rule = opt_nonempty_trimmed(entry, "path").is_some()
            || opt_nonempty_trimmed(entry, "systemProfile").is_some();
        if has_legacy_system_rule {
            warnings.add(
                "legacy_system_process_rule_not_migrated",
                "apps",
                "Legacy exported ELF system process rules are not migrated automatically.",
            );
        }

        let compat = parse_electron(entry.get("electron"));
        let profile_ref = opt_nonempty_trimmed(entry, "profile");
        let routing_mode = opt_nonempty_trimmed(entry, "routingMode");

        let policy = match routing_mode {
            None => resolve_profile_policy(
                profile_ref,
                ApplicationMode::ApplicationProxy,
                compat,
                available_profiles,
                legacy_to_core_profile,
                warnings,
            ),
            Some("follow_system") => None,
            Some("automatic") => {
                if profile_ref.is_some() {
                    warnings.add(
                        "legacy_automatic_saved_profile_not_applied",
                        "apps",
                        "Legacy automatic mode preserves follow-system behavior; saved profile was not auto-activated.",
                    );
                }
                None
            }
            Some("direct") => Some(ApplicationPolicy {
                profile_id: None,
                profile_revision: None,
                mode: ApplicationMode::Direct,
                compatibility: compat,
            }),
            Some("application_proxy") => resolve_profile_policy(
                profile_ref,
                ApplicationMode::ApplicationProxy,
                compat,
                available_profiles,
                legacy_to_core_profile,
                warnings,
            ),
            Some("network_proxy") => resolve_profile_policy(
                profile_ref,
                ApplicationMode::NetworkProxy,
                compat,
                available_profiles,
                legacy_to_core_profile,
                warnings,
            ),
            Some("whole_device") => resolve_profile_policy(
                profile_ref,
                ApplicationMode::WholeDevice,
                compat,
                available_profiles,
                legacy_to_core_profile,
                warnings,
            ),
            Some(_) => {
                warnings.add(
                    "unknown_legacy_routing_mode",
                    "apps",
                    "Unknown legacy routing mode was left unset for review.",
                );
                None
            }
        };

        let (status, reason) = match snapshot.applications.get(&app_id_str) {
            Some(existing)
                if existing.label_override == label_override
                    && existing.group_id == group_id
                    && policies_match_without_revision(
                        existing.policy.as_ref(),
                        policy.as_ref(),
                    ) =>
            {
                (LegacyItemStatus::AlreadyMigrated, None)
            }
            Some(_) => (
                LegacyItemStatus::Conflict,
                Some("application_conflict".to_owned()),
            ),
            None => (LegacyItemStatus::Create, None),
        };
        record_status(counts, status);
        if status == LegacyItemStatus::Create {
            planned.push(PlannedAppCreate {
                id: app_id,
                label_override: label_override.clone(),
                group_id: group_id.clone(),
                policy: policy.clone(),
            });
        }
        previews.push(LegacyAppPreviewDto {
            app_id: app_id_str,
            label_override,
            group_id: group_id.as_ref().map(|id| id.as_str().to_owned()),
            policy_profile_id: policy
                .as_ref()
                .and_then(|p| p.profile_id.as_ref().map(|id| id.as_str().to_owned())),
            policy_mode: policy.as_ref().map(|p| p.mode),
            policy_compatibility: policy.as_ref().map(|p| p.compatibility),
            has_legacy_system_rule,
            status,
            reason,
        });
    }

    Ok((previews, planned))
}

fn resolve_profile_policy(
    profile_ref: Option<&str>,
    mode: ApplicationMode,
    compatibility: ApplicationCompatibility,
    available_profiles: &BTreeSet<String>,
    legacy_to_core_profile: &BTreeMap<String, ProfileId>,
    warnings: &mut WarningCollector,
) -> Option<ApplicationPolicy> {
    let key = profile_ref?;
    if let Some(pid) = legacy_to_core_profile.get(key)
        && available_profiles.contains(pid.as_str())
    {
        return Some(ApplicationPolicy {
            profile_id: Some(pid.clone()),
            profile_revision: Some(1),
            mode,
            compatibility,
        });
    }
    warnings.add(
        "referenced_profile_not_migrated",
        "apps",
        "Legacy application references a profile that was not migrated; policy left unset.",
    );
    None
}

fn warn_subscriptions(root: &Map<String, Value>, warnings: &mut WarningCollector) {
    let Some(subs) = root.get("subscriptions").and_then(Value::as_object) else {
        return;
    };
    for _ in subs.keys() {
        warnings.add(
            "legacy_subscription_urls_not_migrated",
            "subscriptions",
            "Legacy subscription URLs were intentionally excluded and must be re-added through reviewed import.",
        );
    }
}

#[allow(clippy::type_complexity)]
fn parse_and_plan_system_tun(
    root: &Map<String, Value>,
    snapshot: &CoreMigrationSnapshot,
    legacy_to_core_profile: &BTreeMap<String, ProfileId>,
    warnings: &mut WarningCollector,
    counts: &mut LegacyMigrationCountsDto,
) -> Result<
    (
        Vec<LegacyRulePreviewDto>,
        Option<PlannedWholeDeviceUpdate>,
        Option<PlannedRouteRuleSettingsUpdate>,
        Vec<PlannedRouteRuleCreate>,
    ),
    ProviderError,
> {
    let mut previews = Vec::new();
    let mut planned_wd = None;
    let mut planned_rs = None;
    let mut planned_rules = Vec::new();

    let Some(tun) = root.get("systemTun").and_then(Value::as_object) else {
        return Ok((previews, planned_wd, planned_rs, planned_rules));
    };

    if let Some(profile_key) = opt_nonempty_trimmed(tun, "profile") {
        if let Some(mapped_pid) = legacy_to_core_profile.get(profile_key) {
            let (status, reason) = if snapshot.whole_device_policy.enabled {
                if snapshot.whole_device_policy.profile_id.as_ref() == Some(mapped_pid) {
                    (LegacyItemStatus::AlreadyMigrated, None)
                } else {
                    (
                        LegacyItemStatus::Conflict,
                        Some("whole_device_policy_conflict".to_owned()),
                    )
                }
            } else {
                (LegacyItemStatus::Create, None)
            };
            record_status(counts, status);
            if status == LegacyItemStatus::Create {
                planned_wd = Some(PlannedWholeDeviceUpdate {
                    profile_id: mapped_pid.clone(),
                });
            }
            previews.push(LegacyRulePreviewDto {
                kind: "whole_device_policy".to_owned(),
                item_id: "whole_device".to_owned(),
                action: None,
                matcher: None,
                mode: None,
                iran_bypass: None,
                profile_id: Some(mapped_pid.as_str().to_owned()),
                status,
                reason,
            });
        } else {
            warnings.add(
                "referenced_profile_not_migrated",
                "system_tun",
                "Legacy systemTun profile was not migrated; whole-device policy left disabled.",
            );
        }
    }

    let mode = match opt_nonempty_trimmed(tun, "mode") {
        None | Some("global") => RouteRuleMode::Global,
        Some("include") => RouteRuleMode::IncludeOnly,
        Some(_) => {
            warnings.add(
                "invalid_legacy_tun_mode",
                "system_tun",
                "Unknown legacy systemTun mode defaulted to global for preview.",
            );
            RouteRuleMode::Global
        }
    };
    let iran_bypass = bool_true(tun, "iran");
    if iran_bypass {
        warnings.add(
            "legacy_iran_ruleset_requires_bundle_import",
            "system_tun",
            "Legacy Iran bypass flag preserved, but sing-box .srs files are not auto-converted; import a verified Core bundle before enabling live enforcement.",
        );
    }

    let (rs_status, rs_reason) = if !snapshot.route_rules_enabled {
        (LegacyItemStatus::Create, None)
    } else if snapshot.route_rule_settings.mode == mode
        && snapshot.route_rule_settings.iran_bypass == iran_bypass
    {
        (LegacyItemStatus::AlreadyMigrated, None)
    } else if snapshot.route_rule_settings.revision == 1 {
        (LegacyItemStatus::Create, None)
    } else {
        (
            LegacyItemStatus::Conflict,
            Some("route_rule_settings_conflict".to_owned()),
        )
    };
    record_status(counts, rs_status);
    if rs_status == LegacyItemStatus::Create {
        planned_rs = Some(PlannedRouteRuleSettingsUpdate { mode, iran_bypass });
    }
    previews.push(LegacyRulePreviewDto {
        kind: "route_rule_settings".to_owned(),
        item_id: "route_rule_settings".to_owned(),
        action: None,
        matcher: None,
        mode: Some(mode),
        iran_bypass: Some(iran_bypass),
        profile_id: None,
        status: rs_status,
        reason: rs_reason,
    });

    let mut seen_rule_ids = BTreeSet::new();
    for (field, action, priority, note) in [
        (
            "exclude",
            RouteRuleAction::Exclude,
            100u32,
            LEGACY_NOTE_EXCLUDE,
        ),
        (
            "include",
            RouteRuleAction::Include,
            200u32,
            LEGACY_NOTE_INCLUDE,
        ),
    ] {
        let Some(raw_list) = tun.get(field).and_then(Value::as_str) else {
            continue;
        };
        for line in raw_list.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let normalized = if !trimmed.contains("://") {
                trimmed
                    .strip_prefix("*.")
                    .or_else(|| trimmed.strip_prefix('.'))
                    .unwrap_or(trimmed)
                    .trim_end_matches('.')
            } else {
                trimmed
            };
            let matcher = match parse_route_matcher(normalized) {
                Ok(m) if !matches!(m, RouteMatcher::Any) => m,
                _ => {
                    warnings.add(
                        "invalid_legacy_route_rule",
                        "system_tun",
                        "One or more legacy include/exclude entries are invalid and were skipped.",
                    );
                    continue;
                }
            };
            let canonical = matcher.canonical_string();
            let rule_id =
                resolve_hex32_id("route_rule", &format!("{}:{canonical}", action.as_str()));
            if !seen_rule_ids.insert(rule_id.clone()) {
                continue;
            }
            let rule = RouteRule {
                id: rule_id.clone(),
                priority,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher,
                action,
                note: Some(note.to_owned()),
            };
            let (status, reason) = match snapshot.route_rules.get(&rule_id) {
                Some(existing)
                    if existing.scope == rule.scope
                        && existing.matcher == rule.matcher
                        && existing.action == rule.action =>
                {
                    (LegacyItemStatus::AlreadyMigrated, None)
                }
                Some(_) => (
                    LegacyItemStatus::Conflict,
                    Some("route_rule_conflict".to_owned()),
                ),
                None => (LegacyItemStatus::Create, None),
            };
            record_status(counts, status);
            if status == LegacyItemStatus::Create {
                planned_rules.push(PlannedRouteRuleCreate { rule });
            }
            previews.push(LegacyRulePreviewDto {
                kind: "route_rule".to_owned(),
                item_id: rule_id,
                action: Some(action),
                matcher: Some(canonical),
                mode: None,
                iran_bypass: None,
                profile_id: None,
                status,
                reason,
            });
        }
    }

    Ok((previews, planned_wd, planned_rs, planned_rules))
}
