use super::{ApplicationGroupId, ApplicationId, TrafficCapabilityVerdict, TrafficDisposition};
use crate::providers::errors::ProviderError;
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub const MAX_ROUTE_RULES: usize = 1000;
pub const MAX_RULE_PATTERN_BYTES: usize = 253;
pub const MAX_RULE_NOTE_BYTES: usize = 128;
pub const MAX_RULE_SET_DOMAINS: usize = 4096;
pub const MAX_RULE_SET_CIDRS: usize = 2048;

pub const BUILTIN_LOCAL_IPV4_CIDRS: [&str; 8] = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "224.0.0.0/4",
    "255.255.255.255/32",
];

pub const BUILTIN_LOCAL_IPV6_CIDRS: [&str; 4] = ["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];

pub const BUILTIN_LOCAL_DOMAIN_SUFFIXES: [&str; 5] =
    ["localhost", "local", "lan", "home.arpa", "internal"];

pub const BUILTIN_IRAN_DOMAIN_SUFFIXES: [&str; 1] = ["ir"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteRuleMode {
    Global,
    IncludeOnly,
}

impl RouteRuleMode {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        match value {
            "global" => Ok(Self::Global),
            "include_only" => Ok(Self::IncludeOnly),
            _ => Err(ProviderError::InvalidField("route_rule_mode")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::IncludeOnly => "include_only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsRuleStrategy {
    ProviderOnly,
    SplitByRule,
    BlockAll,
}

impl DnsRuleStrategy {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        match value {
            "provider_only" => Ok(Self::ProviderOnly),
            "split_by_rule" => Ok(Self::SplitByRule),
            "block_all" => Ok(Self::BlockAll),
            _ => Err(ProviderError::InvalidField("dns_strategy")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProviderOnly => "provider_only",
            Self::SplitByRule => "split_by_rule",
            Self::BlockAll => "block_all",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteRuleAction {
    Include,
    Exclude,
    Block,
}

impl RouteRuleAction {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        match value {
            "include" => Ok(Self::Include),
            "exclude" => Ok(Self::Exclude),
            "block" => Ok(Self::Block),
            _ => Err(ProviderError::InvalidField("route_rule_action")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Include => "include",
            Self::Exclude => "exclude",
            Self::Block => "block",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteRuleScope {
    WholeDevice,
    ApplicationGroup(String),
    Application(String),
}

impl RouteRuleScope {
    pub fn parse(raw: &str) -> Result<Self, ProviderError> {
        if raw == "whole_device" {
            return Ok(Self::WholeDevice);
        }
        if let Some(id) = raw.strip_prefix("group:") {
            let parsed = ApplicationGroupId::parse(id)?;
            return Ok(Self::ApplicationGroup(parsed.as_str().to_owned()));
        }
        if let Some(id) = raw.strip_prefix("app:") {
            let parsed = ApplicationId::parse(id)?;
            return Ok(Self::Application(parsed.as_str().to_owned()));
        }
        Err(ProviderError::InvalidField("route_rule_scope"))
    }

    pub fn from_parts(kind: &str, scope_id: Option<&str>) -> Result<Self, ProviderError> {
        match (kind, scope_id) {
            ("whole_device", None) => Ok(Self::WholeDevice),
            ("application_group", Some(id)) => {
                let parsed = ApplicationGroupId::parse(id)?;
                Ok(Self::ApplicationGroup(parsed.as_str().to_owned()))
            }
            ("application", Some(id)) => {
                let parsed = ApplicationId::parse(id)?;
                Ok(Self::Application(parsed.as_str().to_owned()))
            }
            _ => Err(ProviderError::InvalidField("route_rule_scope")),
        }
    }

    pub fn scope_kind(&self) -> &'static str {
        match self {
            Self::WholeDevice => "whole_device",
            Self::ApplicationGroup(_) => "application_group",
            Self::Application(_) => "application",
        }
    }

    pub fn scope_id(&self) -> Option<&str> {
        match self {
            Self::WholeDevice => None,
            Self::ApplicationGroup(id) | Self::Application(id) => Some(id.as_str()),
        }
    }

    pub fn canonical_tag(&self) -> String {
        match self {
            Self::WholeDevice => "whole_device".to_owned(),
            Self::ApplicationGroup(id) => format!("group:{id}"),
            Self::Application(id) => format!("app:{id}"),
        }
    }

    pub fn validate(&self) -> Result<(), ProviderError> {
        match self {
            Self::WholeDevice => Ok(()),
            Self::ApplicationGroup(id) => ApplicationGroupId::parse(id).map(|_| ()),
            Self::Application(id) => ApplicationId::parse(id).map(|_| ()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMatcher {
    Any,
    DomainExact(String),
    DomainSuffix(String),
    DomainKeyword(String),
    IpCidrV4 { network: Ipv4Addr, prefix_len: u8 },
    IpCidrV6 { network: Ipv6Addr, prefix_len: u8 },
    CountryRuleSet(String),
}

impl RouteMatcher {
    pub fn matcher_kind(&self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::DomainExact(_) => "domain_exact",
            Self::DomainSuffix(_) => "domain_suffix",
            Self::DomainKeyword(_) => "domain_keyword",
            Self::IpCidrV4 { .. } => "ip_cidr_v4",
            Self::IpCidrV6 { .. } => "ip_cidr_v6",
            Self::CountryRuleSet(_) => "country_rule_set",
        }
    }

    pub fn matcher_value(&self) -> String {
        match self {
            Self::Any => "*".to_owned(),
            Self::DomainExact(d) | Self::DomainSuffix(d) | Self::DomainKeyword(d) => d.clone(),
            Self::IpCidrV4 {
                network,
                prefix_len,
            } => format!("{network}/{prefix_len}"),
            Self::IpCidrV6 {
                network,
                prefix_len,
            } => format!("{network}/{prefix_len}"),
            Self::CountryRuleSet(cc) => cc.clone(),
        }
    }

    pub fn canonical_string(&self) -> String {
        match self {
            Self::Any => "any".to_owned(),
            Self::DomainExact(d) => format!("exact:{d}"),
            Self::DomainSuffix(d) => format!("suffix:{d}"),
            Self::DomainKeyword(k) => format!("keyword:{k}"),
            Self::IpCidrV4 {
                network,
                prefix_len,
            } => format!("{network}/{prefix_len}"),
            Self::IpCidrV6 {
                network,
                prefix_len,
            } => format!("{network}/{prefix_len}"),
            Self::CountryRuleSet(cc) => format!("country:{cc}"),
        }
    }

    pub fn from_kind_value(kind: &str, value: &str) -> Result<Self, ProviderError> {
        let m = match kind {
            "any" if value == "*" => Self::Any,
            "domain_exact" => Self::DomainExact(normalize_domain(value)?),
            "domain_suffix" => Self::DomainSuffix(normalize_domain(value)?),
            "domain_keyword" => Self::DomainKeyword(validate_keyword(value)?),
            "ip_cidr_v4" => {
                let (network, prefix_len) = parse_ipv4_cidr(value)?;
                Self::IpCidrV4 {
                    network,
                    prefix_len,
                }
            }
            "ip_cidr_v6" => {
                let (network, prefix_len) = parse_ipv6_cidr(value)?;
                Self::IpCidrV6 {
                    network,
                    prefix_len,
                }
            }
            "country_rule_set" => Self::CountryRuleSet(validate_country_code(value)?),
            _ => return Err(ProviderError::InvalidField("matcher")),
        };
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<(), ProviderError> {
        match self {
            Self::Any => Ok(()),
            Self::DomainExact(d) | Self::DomainSuffix(d) => {
                let norm = normalize_domain(d)?;
                if &norm != d {
                    return Err(ProviderError::InvalidField("matcher"));
                }
                Ok(())
            }
            Self::DomainKeyword(k) => {
                let valid = validate_keyword(k)?;
                if &valid != k {
                    return Err(ProviderError::InvalidField("matcher"));
                }
                Ok(())
            }
            Self::IpCidrV4 {
                network,
                prefix_len,
            } => {
                if !(1..=32).contains(prefix_len) || *network != mask_ipv4(*network, *prefix_len) {
                    return Err(ProviderError::InvalidField("matcher"));
                }
                Ok(())
            }
            Self::IpCidrV6 {
                network,
                prefix_len,
            } => {
                if !(1..=128).contains(prefix_len) || *network != mask_ipv6(*network, *prefix_len) {
                    return Err(ProviderError::InvalidField("matcher"));
                }
                Ok(())
            }
            Self::CountryRuleSet(cc) => {
                let valid = validate_country_code(cc)?;
                if &valid != cc {
                    return Err(ProviderError::InvalidField("matcher"));
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRule {
    pub id: String,
    pub priority: u32,
    pub enabled: bool,
    pub scope: RouteRuleScope,
    pub matcher: RouteMatcher,
    pub action: RouteRuleAction,
    pub note: Option<String>,
}

impl RouteRule {
    pub fn validate(&self) -> Result<(), ProviderError> {
        if !is_valid_rule_id(&self.id) {
            return Err(ProviderError::InvalidField("rule_id"));
        }
        self.validate_without_id()
    }

    pub fn validate_without_id(&self) -> Result<(), ProviderError> {
        if !(1..=100_000).contains(&self.priority) {
            return Err(ProviderError::InvalidField("priority"));
        }
        self.scope.validate()?;
        self.matcher.validate()?;
        if matches!(self.matcher, RouteMatcher::Any)
            && matches!(self.scope, RouteRuleScope::WholeDevice)
        {
            return Err(ProviderError::InvalidField("route_rule"));
        }
        if let Some(ref note) = self.note
            && (note.len() > MAX_RULE_NOTE_BYTES || note.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(ProviderError::InvalidField("note"));
        }
        Ok(())
    }
}

pub fn is_valid_rule_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRuleSettings {
    pub revision: u64,
    pub mode: RouteRuleMode,
    pub local_bypass: bool,
    pub iran_bypass: bool,
    pub dns_strategy: DnsRuleStrategy,
    pub iran_bundle_sha256: Option<String>,
}

impl RouteRuleSettings {
    pub fn default_settings() -> Self {
        Self {
            revision: 1,
            mode: RouteRuleMode::Global,
            local_bypass: true,
            iran_bypass: false,
            dns_strategy: DnsRuleStrategy::ProviderOnly,
            iran_bundle_sha256: None,
        }
    }

    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.revision == 0 {
            return Err(ProviderError::InvalidField("revision"));
        }
        if let Some(ref sha) = self.iran_bundle_sha256
            && !is_valid_sha256_hex(sha)
        {
            return Err(ProviderError::InvalidField("iran_bundle_sha256"));
        }
        Ok(())
    }
}

pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountryRuleBundle {
    pub country_code: String,
    pub domain_suffixes: Vec<String>,
    pub ipv4_cidrs: Vec<(Ipv4Addr, u8)>,
    pub ipv6_cidrs: Vec<(Ipv6Addr, u8)>,
}

impl CountryRuleBundle {
    pub fn validate(&self) -> Result<(), ProviderError> {
        let cc = validate_country_code(&self.country_code)?;
        if cc != self.country_code {
            return Err(ProviderError::InvalidField("country_code"));
        }
        if self.domain_suffixes.len() > MAX_RULE_SET_DOMAINS {
            return Err(ProviderError::Capacity);
        }
        if self.ipv4_cidrs.len() > MAX_RULE_SET_CIDRS || self.ipv6_cidrs.len() > MAX_RULE_SET_CIDRS
        {
            return Err(ProviderError::Capacity);
        }
        for dom in &self.domain_suffixes {
            let norm = normalize_domain(dom)?;
            if &norm != dom {
                return Err(ProviderError::InvalidField("country_bundle_domain"));
            }
        }
        for &(net, prefix) in &self.ipv4_cidrs {
            if !(1..=32).contains(&prefix) || net != mask_ipv4(net, prefix) {
                return Err(ProviderError::InvalidField("country_bundle_ipv4"));
            }
        }
        for &(net, prefix) in &self.ipv6_cidrs {
            if !(1..=128).contains(&prefix) || net != mask_ipv6(net, prefix) {
                return Err(ProviderError::InvalidField("country_bundle_ipv6"));
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn canonical_sha256_hex(&self) -> String {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        ctx.update(b"roxiproxy-country-bundle-v1\n");
        ctx.update(self.country_code.as_bytes());
        ctx.update(b"\n");

        let mut domains = self.domain_suffixes.clone();
        domains.sort();
        domains.dedup();
        for d in &domains {
            ctx.update(b"D:");
            ctx.update(d.as_bytes());
            ctx.update(b"\n");
        }

        let mut v4: Vec<(u32, u8)> = self
            .ipv4_cidrs
            .iter()
            .map(|&(ip, p)| (u32::from(mask_ipv4(ip, p)), p))
            .collect();
        v4.sort();
        v4.dedup();
        for (ip, p) in v4 {
            ctx.update(format!("4:{}/{p}\n", Ipv4Addr::from(ip)).as_bytes());
        }

        let mut v6: Vec<(u128, u8)> = self
            .ipv6_cidrs
            .iter()
            .map(|&(ip, p)| (u128::from(mask_ipv6(ip, p)), p))
            .collect();
        v6.sort();
        v6.dedup();
        for (ip, p) in v6 {
            ctx.update(format!("6:{}/{p}\n", Ipv6Addr::from(ip)).as_bytes());
        }

        hex::encode(ctx.finish().as_ref())
    }

    #[cfg(target_os = "linux")]
    pub fn verify_digest(&self, expected_sha256: &str) -> Result<(), ProviderError> {
        if !is_valid_sha256_hex(expected_sha256) {
            return Err(ProviderError::InvalidField("iran_bundle_sha256"));
        }
        self.validate()?;
        let actual = self.canonical_sha256_hex();
        let diff = actual
            .as_bytes()
            .iter()
            .zip(expected_sha256.as_bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff == 0 {
            Ok(())
        } else {
            Err(ProviderError::Credential)
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn verify_digest(&self, expected_sha256: &str) -> Result<(), ProviderError> {
        let _ = expected_sha256;
        Err(ProviderError::UnsupportedOperation)
    }

    fn matches_query(&self, domain: Option<&str>, ip: Option<IpAddr>) -> bool {
        if let Some(d) = domain
            && self
                .domain_suffixes
                .iter()
                .any(|suffix| domain_matches_suffix(d, suffix))
        {
            return true;
        }
        match ip {
            Some(IpAddr::V4(v4)) => self
                .ipv4_cidrs
                .iter()
                .any(|&(net, p)| ip_in_cidr_v4(v4, net, p)),
            Some(IpAddr::V6(v6)) => self
                .ipv6_cidrs
                .iter()
                .any(|&(net, p)| ip_in_cidr_v6(v6, net, p)),
            None => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteDecisionTier {
    EngineBypass,
    Loopback,
    ExplicitBlock,
    SplitTunnelScopeRule,
    WholeDeviceUserRule,
    LocalBypass,
    IranBypass,
    ScopeDefault,
    ModeDefault,
}

impl RouteDecisionTier {
    pub const CANONICAL_ORDER: [Self; 9] = [
        Self::EngineBypass,
        Self::Loopback,
        Self::ExplicitBlock,
        Self::SplitTunnelScopeRule,
        Self::WholeDeviceUserRule,
        Self::LocalBypass,
        Self::IranBypass,
        Self::ScopeDefault,
        Self::ModeDefault,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteDecisionTarget {
    EngineBypassDirect,
    LoopbackLocal,
    SelectedProvider,
    DirectBypass,
    BlockedFailClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsDecisionTarget {
    ProviderDns,
    LocalBootstrapDns,
    BlockedFailClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeDefaultDecision {
    SelectedProvider,
    DirectBypass,
    BlockedFailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteQuery {
    pub domain: Option<String>,
    pub ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub is_udp: bool,
    pub is_dns: bool,
    pub app_id: Option<String>,
    pub group_id: Option<String>,
    pub is_engine_process: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecision {
    pub target: RouteDecisionTarget,
    pub dns_target: DnsDecisionTarget,
    pub winning_tier: RouteDecisionTier,
    pub matched_rule_id: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteRuleConflictKind {
    DuplicateRule,
    ContradictoryAction,
    ShadowedRule,
    LoopbackProtectedOverride,
    OverridesLocalBypass,
    OverridesIranBypass,
    DnsLeakConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleConflictSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRuleConflict {
    pub kind: RouteRuleConflictKind,
    pub severity: RuleConflictSeverity,
    pub primary_rule_id: Option<String>,
    pub secondary_rule_id: Option<String>,
    pub summary: String,
}

pub struct RouteEvaluationContext<'a> {
    pub settings: &'a RouteRuleSettings,
    pub rules: &'a [RouteRule],
    pub country_bundle: Option<&'a CountryRuleBundle>,
    pub scope_default: Option<ScopeDefaultDecision>,
    pub provider_verdict: Option<TrafficCapabilityVerdict>,
}

pub fn mask_ipv4(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    let mask = if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - u32::from(prefix_len))
    };
    Ipv4Addr::from(u32::from(ip) & mask)
}

pub fn mask_ipv6(ip: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let mask = if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - u32::from(prefix_len))
    };
    Ipv6Addr::from(u128::from(ip) & mask)
}

pub fn ip_in_cidr_v4(ip: Ipv4Addr, network: Ipv4Addr, prefix_len: u8) -> bool {
    if !(1..=32).contains(&prefix_len) {
        return false;
    }
    mask_ipv4(ip, prefix_len) == mask_ipv4(network, prefix_len)
}

pub fn ip_in_cidr_v6(ip: Ipv6Addr, network: Ipv6Addr, prefix_len: u8) -> bool {
    if !(1..=128).contains(&prefix_len) {
        return false;
    }
    mask_ipv6(ip, prefix_len) == mask_ipv6(network, prefix_len)
}

pub fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    let s = suffix.trim_end_matches('.').to_ascii_lowercase();
    d == s || (d.len() > s.len() && d.ends_with(&s) && d.as_bytes()[d.len() - s.len() - 1] == b'.')
}

pub fn normalize_domain(raw: &str) -> Result<String, ProviderError> {
    let cleaned = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty()
        || cleaned.len() > MAX_RULE_PATTERN_BYTES
        || cleaned
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ProviderError::InvalidField("matcher"));
    }
    for label in cleaned.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(ProviderError::InvalidField("matcher"));
        }
    }
    Ok(cleaned)
}

fn validate_keyword(raw: &str) -> Result<String, ProviderError> {
    let cleaned = raw.trim().to_ascii_lowercase();
    if !(3..=64).contains(&cleaned.len())
        || cleaned
            .bytes()
            .any(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'))
        || !cleaned.bytes().any(|b| b.is_ascii_alphanumeric())
    {
        return Err(ProviderError::InvalidField("matcher"));
    }
    Ok(cleaned)
}

fn validate_country_code(raw: &str) -> Result<String, ProviderError> {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.len() != 2 || !upper.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ProviderError::InvalidField("country_code"));
    }
    Ok(upper)
}

fn parse_ipv4_cidr(raw: &str) -> Result<(Ipv4Addr, u8), ProviderError> {
    let Some((addr_s, prefix_s)) = raw.split_once('/') else {
        return Err(ProviderError::InvalidField("matcher"));
    };
    let addr: Ipv4Addr = addr_s
        .parse()
        .map_err(|_| ProviderError::InvalidField("matcher"))?;
    let prefix_len: u8 = prefix_s
        .parse()
        .map_err(|_| ProviderError::InvalidField("matcher"))?;
    if !(1..=32).contains(&prefix_len) {
        return Err(ProviderError::InvalidField("matcher"));
    }
    Ok((mask_ipv4(addr, prefix_len), prefix_len))
}

fn parse_ipv6_cidr(raw: &str) -> Result<(Ipv6Addr, u8), ProviderError> {
    let Some((addr_s, prefix_s)) = raw.split_once('/') else {
        return Err(ProviderError::InvalidField("matcher"));
    };
    let addr: Ipv6Addr = addr_s
        .parse()
        .map_err(|_| ProviderError::InvalidField("matcher"))?;
    let prefix_len: u8 = prefix_s
        .parse()
        .map_err(|_| ProviderError::InvalidField("matcher"))?;
    if !(1..=128).contains(&prefix_len) {
        return Err(ProviderError::InvalidField("matcher"));
    }
    Ok((mask_ipv6(addr, prefix_len), prefix_len))
}

fn parse_cidr_or_ip_only(raw: &str) -> Result<RouteMatcher, ProviderError> {
    if raw.contains('/') {
        if let Ok((network, prefix_len)) = parse_ipv4_cidr(raw) {
            return Ok(RouteMatcher::IpCidrV4 {
                network,
                prefix_len,
            });
        }
        if let Ok((network, prefix_len)) = parse_ipv6_cidr(raw) {
            return Ok(RouteMatcher::IpCidrV6 {
                network,
                prefix_len,
            });
        }
        return Err(ProviderError::InvalidField("matcher"));
    }
    if let Ok(v4) = raw.parse::<Ipv4Addr>() {
        return Ok(RouteMatcher::IpCidrV4 {
            network: v4,
            prefix_len: 32,
        });
    }
    if let Ok(v6) = raw.parse::<Ipv6Addr>() {
        return Ok(RouteMatcher::IpCidrV6 {
            network: v6,
            prefix_len: 128,
        });
    }
    Err(ProviderError::InvalidField("matcher"))
}

pub fn parse_route_matcher(raw: &str) -> Result<RouteMatcher, ProviderError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || raw.len() > MAX_RULE_PATTERN_BYTES
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ProviderError::InvalidField("matcher"));
    }

    if trimmed == "any" {
        return Ok(RouteMatcher::Any);
    }
    if let Some(rest) = trimmed.strip_prefix("exact:") {
        return Ok(RouteMatcher::DomainExact(normalize_domain(rest)?));
    }
    if let Some(rest) = trimmed.strip_prefix("suffix:") {
        let stripped = rest
            .strip_prefix("*.")
            .or_else(|| rest.strip_prefix('.'))
            .unwrap_or(rest);
        return Ok(RouteMatcher::DomainSuffix(normalize_domain(stripped)?));
    }
    if let Some(rest) = trimmed.strip_prefix("keyword:") {
        return Ok(RouteMatcher::DomainKeyword(validate_keyword(rest)?));
    }
    if let Some(rest) = trimmed.strip_prefix("cidr:") {
        if !rest.contains('/') {
            return Err(ProviderError::InvalidField("matcher"));
        }
        return parse_cidr_or_ip_only(rest);
    }
    if let Some(rest) = trimmed.strip_prefix("ip:") {
        if rest.contains('/') {
            return Err(ProviderError::InvalidField("matcher"));
        }
        return parse_cidr_or_ip_only(rest);
    }
    if let Some(rest) = trimmed.strip_prefix("country:") {
        return Ok(RouteMatcher::CountryRuleSet(validate_country_code(rest)?));
    }

    if trimmed.contains("://") {
        #[cfg(target_os = "linux")]
        {
            let parsed =
                url::Url::parse(trimmed).map_err(|_| ProviderError::InvalidField("matcher"))?;
            if !matches!(parsed.scheme(), "http" | "https")
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
                || parsed.port().is_some()
                || (!parsed.path().is_empty() && parsed.path() != "/")
            {
                return Err(ProviderError::InvalidField("matcher"));
            }
            return match parsed.host() {
                Some(url::Host::Ipv4(v4)) => Ok(RouteMatcher::IpCidrV4 {
                    network: v4,
                    prefix_len: 32,
                }),
                Some(url::Host::Ipv6(v6)) => Ok(RouteMatcher::IpCidrV6 {
                    network: v6,
                    prefix_len: 128,
                }),
                Some(url::Host::Domain(dom)) => {
                    Ok(RouteMatcher::DomainSuffix(normalize_domain(dom)?))
                }
                None => Err(ProviderError::InvalidField("matcher")),
            };
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(ProviderError::InvalidField("matcher"));
        }
    }

    if let Ok(ip_matcher) = parse_cidr_or_ip_only(trimmed) {
        return Ok(ip_matcher);
    }

    let stripped = trimmed
        .strip_prefix("*.")
        .or_else(|| trimmed.strip_prefix('.'))
        .unwrap_or(trimmed);
    Ok(RouteMatcher::DomainSuffix(normalize_domain(stripped)?))
}

fn is_loopback_query(domain: Option<&str>, ip: Option<IpAddr>) -> bool {
    if let Some(addr) = ip {
        match addr {
            IpAddr::V4(v4) if v4.is_loopback() => return true,
            IpAddr::V6(v6) if v6.is_loopback() => return true,
            _ => {}
        }
    }
    domain.is_some_and(|d| domain_matches_suffix(d, "localhost"))
}

fn is_builtin_local_query(domain: Option<&str>, ip: Option<IpAddr>) -> bool {
    if let Some(d) = domain
        && BUILTIN_LOCAL_DOMAIN_SUFFIXES
            .iter()
            .any(|s| domain_matches_suffix(d, s))
    {
        return true;
    }
    match ip {
        Some(IpAddr::V4(v4)) => BUILTIN_LOCAL_IPV4_CIDRS.iter().any(|cidr| {
            parse_ipv4_cidr(cidr).is_ok_and(|(net, prefix)| ip_in_cidr_v4(v4, net, prefix))
        }),
        Some(IpAddr::V6(v6)) => BUILTIN_LOCAL_IPV6_CIDRS.iter().any(|cidr| {
            parse_ipv6_cidr(cidr).is_ok_and(|(net, prefix)| ip_in_cidr_v6(v6, net, prefix))
        }),
        None => false,
    }
}

fn iran_bundle_verified<'a>(
    settings: &RouteRuleSettings,
    bundle: Option<&'a CountryRuleBundle>,
) -> Result<Option<&'a CountryRuleBundle>, &'static str> {
    if let Some(ref expected_sha) = settings.iran_bundle_sha256 {
        let Some(b) = bundle else {
            return Err("iran_bundle_unverified");
        };
        if b.country_code != "IR" || b.verify_digest(expected_sha).is_err() {
            return Err("iran_bundle_unverified");
        }
        return Ok(Some(b));
    }
    if let Some(b) = bundle {
        if b.country_code != "IR" || b.validate().is_err() {
            return Err("iran_bundle_invalid");
        }
        return Ok(Some(b));
    }
    Ok(None)
}

fn matcher_matches(
    matcher: &RouteMatcher,
    domain: Option<&str>,
    ip: Option<IpAddr>,
    settings: &RouteRuleSettings,
    bundle: Option<&CountryRuleBundle>,
) -> Result<bool, &'static str> {
    match matcher {
        RouteMatcher::Any => Ok(true),
        RouteMatcher::DomainExact(d) => Ok(domain.is_some_and(|qd| qd == d)),
        RouteMatcher::DomainSuffix(s) => Ok(domain.is_some_and(|qd| domain_matches_suffix(qd, s))),
        RouteMatcher::DomainKeyword(k) => Ok(domain.is_some_and(|qd| qd.contains(k.as_str()))),
        RouteMatcher::IpCidrV4 {
            network,
            prefix_len,
        } => Ok(matches!(
            ip,
            Some(IpAddr::V4(v4)) if ip_in_cidr_v4(v4, *network, *prefix_len)
        )),
        RouteMatcher::IpCidrV6 {
            network,
            prefix_len,
        } => Ok(matches!(
            ip,
            Some(IpAddr::V6(v6)) if ip_in_cidr_v6(v6, *network, *prefix_len)
        )),
        RouteMatcher::CountryRuleSet(cc) => {
            if cc == "IR" {
                let verified_bundle = iran_bundle_verified(settings, bundle)?;
                if let Some(d) = domain
                    && BUILTIN_IRAN_DOMAIN_SUFFIXES
                        .iter()
                        .any(|s| domain_matches_suffix(d, s))
                {
                    return Ok(true);
                }
                Ok(verified_bundle.is_some_and(|b| b.matches_query(domain, ip)))
            } else {
                Ok(bundle
                    .filter(|b| b.country_code == *cc && b.validate().is_ok())
                    .is_some_and(|b| b.matches_query(domain, ip)))
            }
        }
    }
}

fn matcher_specificity_key(matcher: &RouteMatcher) -> (u8, u16, u16) {
    match matcher {
        RouteMatcher::DomainExact(_) => (0, 0, 0),
        RouteMatcher::DomainSuffix(s) => {
            let labels = s.split('.').count().min(u16::MAX as usize) as u16;
            let len = s.len().min(u16::MAX as usize) as u16;
            (1, u16::MAX - labels, u16::MAX - len)
        }
        RouteMatcher::DomainKeyword(k) => {
            let len = k.len().min(u16::MAX as usize) as u16;
            (2, 0, u16::MAX - len)
        }
        RouteMatcher::IpCidrV4 { prefix_len, .. } | RouteMatcher::IpCidrV6 { prefix_len, .. } => {
            (3, u16::MAX - u16::from(*prefix_len), 0)
        }
        RouteMatcher::CountryRuleSet(_) => (4, 0, 0),
        RouteMatcher::Any => (5, 0, 0),
    }
}

fn action_rank(action: RouteRuleAction) -> u8 {
    match action {
        RouteRuleAction::Block => 0,
        RouteRuleAction::Include => 1,
        RouteRuleAction::Exclude => 2,
    }
}

fn scope_rank_for_query(scope: &RouteRuleScope, query: &RouteQuery) -> Option<u8> {
    match scope {
        RouteRuleScope::Application(id) => {
            (query.app_id.as_deref() == Some(id.as_str())).then_some(0)
        }
        RouteRuleScope::ApplicationGroup(id) => {
            (query.group_id.as_deref() == Some(id.as_str())).then_some(1)
        }
        RouteRuleScope::WholeDevice => Some(2),
    }
}

fn compare_matching_rules(a: (u8, &RouteRule), b: (u8, &RouteRule)) -> Ordering {
    (
        a.0,
        matcher_specificity_key(&a.1.matcher),
        action_rank(a.1.action),
        a.1.priority,
        &a.1.id,
    )
        .cmp(&(
            b.0,
            matcher_specificity_key(&b.1.matcher),
            action_rank(b.1.action),
            b.1.priority,
            &b.1.id,
        ))
}

fn provider_supports_query(verdict: TrafficCapabilityVerdict, query: &RouteQuery) -> bool {
    let ip_ok = match query.ip {
        Some(IpAddr::V4(_)) => verdict.ipv4 == TrafficDisposition::RoutedViaSelectedProvider,
        Some(IpAddr::V6(_)) => verdict.ipv6 == TrafficDisposition::RoutedViaSelectedProvider,
        None => {
            verdict.ipv4 == TrafficDisposition::RoutedViaSelectedProvider
                || verdict.ipv6 == TrafficDisposition::RoutedViaSelectedProvider
        }
    };
    let l4_ok = if query.is_udp {
        verdict.udp == TrafficDisposition::RoutedViaSelectedProvider
    } else {
        verdict.tcp == TrafficDisposition::RoutedViaSelectedProvider
    };
    let quic_ok = if query.is_udp && query.port == Some(443) {
        verdict.quic == TrafficDisposition::RoutedViaSelectedProvider
    } else {
        true
    };
    let dns_ok = if query.is_dns || query.port == Some(53) {
        verdict.dns == TrafficDisposition::RoutedViaSelectedProvider
    } else {
        true
    };
    ip_ok && l4_ok && quic_ok && dns_ok
}

fn finalize_decision(
    query: &RouteQuery,
    ctx: &RouteEvaluationContext<'_>,
    mut target: RouteDecisionTarget,
    winning_tier: RouteDecisionTier,
    matched_rule_id: Option<String>,
    mut reason: String,
) -> RouteDecision {
    if (query.is_dns || query.port == Some(53))
        && ctx.settings.dns_strategy == DnsRuleStrategy::BlockAll
        && !matches!(
            target,
            RouteDecisionTarget::EngineBypassDirect | RouteDecisionTarget::LoopbackLocal
        )
    {
        target = RouteDecisionTarget::BlockedFailClosed;
        reason = "dns_blocked_by_policy".to_owned();
    }

    if target == RouteDecisionTarget::SelectedProvider {
        let supported = ctx
            .provider_verdict
            .is_some_and(|v| provider_supports_query(v, query));
        if !supported {
            target = RouteDecisionTarget::BlockedFailClosed;
            reason = if ctx.provider_verdict.is_none() {
                "no_active_provider_fail_closed".to_owned()
            } else {
                "capability_unsupported_fail_closed".to_owned()
            };
        }
    }

    let dns_target = match target {
        RouteDecisionTarget::BlockedFailClosed => DnsDecisionTarget::BlockedFailClosed,
        RouteDecisionTarget::EngineBypassDirect | RouteDecisionTarget::LoopbackLocal => {
            DnsDecisionTarget::LocalBootstrapDns
        }
        RouteDecisionTarget::SelectedProvider => match ctx.settings.dns_strategy {
            DnsRuleStrategy::BlockAll => DnsDecisionTarget::BlockedFailClosed,
            DnsRuleStrategy::ProviderOnly | DnsRuleStrategy::SplitByRule => {
                if ctx
                    .provider_verdict
                    .is_some_and(|v| v.dns == TrafficDisposition::RoutedViaSelectedProvider)
                {
                    DnsDecisionTarget::ProviderDns
                } else {
                    DnsDecisionTarget::BlockedFailClosed
                }
            }
        },
        RouteDecisionTarget::DirectBypass => match ctx.settings.dns_strategy {
            DnsRuleStrategy::BlockAll => DnsDecisionTarget::BlockedFailClosed,
            DnsRuleStrategy::ProviderOnly => {
                if ctx
                    .provider_verdict
                    .is_some_and(|v| v.dns == TrafficDisposition::RoutedViaSelectedProvider)
                {
                    DnsDecisionTarget::ProviderDns
                } else {
                    DnsDecisionTarget::BlockedFailClosed
                }
            }
            DnsRuleStrategy::SplitByRule => DnsDecisionTarget::LocalBootstrapDns,
        },
    };

    RouteDecision {
        target,
        dns_target,
        winning_tier,
        matched_rule_id,
        reason,
    }
}

pub fn evaluate_route_decision(
    query: &RouteQuery,
    ctx: &RouteEvaluationContext<'_>,
) -> RouteDecision {
    let norm_domain = query
        .domain
        .as_deref()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    let domain_ref = norm_domain.as_deref();

    // Tier 1: Engine recursion bypass.
    if query.is_engine_process {
        return finalize_decision(
            query,
            ctx,
            RouteDecisionTarget::EngineBypassDirect,
            RouteDecisionTier::EngineBypass,
            None,
            "engine_recursion_bypass".to_owned(),
        );
    }

    // Tier 2: Loopback protection.
    if is_loopback_query(domain_ref, query.ip) {
        return finalize_decision(
            query,
            ctx,
            RouteDecisionTarget::LoopbackLocal,
            RouteDecisionTier::Loopback,
            None,
            "loopback_protected".to_owned(),
        );
    }

    // Tier 3: Explicit Block rules across matching scopes (App > Group > WholeDevice).
    let mut block_matches: Vec<(u8, &RouteRule)> = Vec::new();
    for rule in ctx
        .rules
        .iter()
        .filter(|r| r.enabled && r.action == RouteRuleAction::Block)
    {
        let Some(s_rank) = scope_rank_for_query(&rule.scope, query) else {
            continue;
        };
        match matcher_matches(
            &rule.matcher,
            domain_ref,
            query.ip,
            ctx.settings,
            ctx.country_bundle,
        ) {
            Ok(true) => block_matches.push((s_rank, rule)),
            Ok(false) => {}
            Err(err_reason) => {
                return RouteDecision {
                    target: RouteDecisionTarget::BlockedFailClosed,
                    dns_target: DnsDecisionTarget::BlockedFailClosed,
                    winning_tier: RouteDecisionTier::ExplicitBlock,
                    matched_rule_id: Some(rule.id.clone()),
                    reason: err_reason.to_owned(),
                };
            }
        }
    }
    if let Some((_, best)) = block_matches
        .into_iter()
        .min_by(|a, b| compare_matching_rules(*a, *b))
    {
        return finalize_decision(
            query,
            ctx,
            RouteDecisionTarget::BlockedFailClosed,
            RouteDecisionTier::ExplicitBlock,
            Some(best.id.clone()),
            format!("explicit_block:{}", best.matcher.canonical_string()),
        );
    }

    // Tier 4: Split-tunnel scope rules (Application > ApplicationGroup).
    let mut scope_matches: Vec<(u8, &RouteRule)> = Vec::new();
    for rule in ctx.rules.iter().filter(|r| {
        r.enabled
            && r.action != RouteRuleAction::Block
            && !matches!(r.scope, RouteRuleScope::WholeDevice)
    }) {
        let Some(s_rank) = scope_rank_for_query(&rule.scope, query) else {
            continue;
        };
        match matcher_matches(
            &rule.matcher,
            domain_ref,
            query.ip,
            ctx.settings,
            ctx.country_bundle,
        ) {
            Ok(true) => scope_matches.push((s_rank, rule)),
            Ok(false) => {}
            Err(err_reason) => {
                return RouteDecision {
                    target: RouteDecisionTarget::BlockedFailClosed,
                    dns_target: DnsDecisionTarget::BlockedFailClosed,
                    winning_tier: RouteDecisionTier::SplitTunnelScopeRule,
                    matched_rule_id: Some(rule.id.clone()),
                    reason: err_reason.to_owned(),
                };
            }
        }
    }
    if let Some((_, best)) = scope_matches
        .into_iter()
        .min_by(|a, b| compare_matching_rules(*a, *b))
    {
        let target = match best.action {
            RouteRuleAction::Include => RouteDecisionTarget::SelectedProvider,
            RouteRuleAction::Exclude => RouteDecisionTarget::DirectBypass,
            RouteRuleAction::Block => RouteDecisionTarget::BlockedFailClosed,
        };
        return finalize_decision(
            query,
            ctx,
            target,
            RouteDecisionTier::SplitTunnelScopeRule,
            Some(best.id.clone()),
            format!(
                "split_tunnel_{}:{}",
                best.action.as_str(),
                best.matcher.canonical_string()
            ),
        );
    }

    // Tier 5: Whole-Device user Include / Exclude rules.
    let mut wd_matches: Vec<(u8, &RouteRule)> = Vec::new();
    for rule in ctx.rules.iter().filter(|r| {
        r.enabled
            && r.action != RouteRuleAction::Block
            && matches!(r.scope, RouteRuleScope::WholeDevice)
    }) {
        match matcher_matches(
            &rule.matcher,
            domain_ref,
            query.ip,
            ctx.settings,
            ctx.country_bundle,
        ) {
            Ok(true) => wd_matches.push((2, rule)),
            Ok(false) => {}
            Err(err_reason) => {
                return RouteDecision {
                    target: RouteDecisionTarget::BlockedFailClosed,
                    dns_target: DnsDecisionTarget::BlockedFailClosed,
                    winning_tier: RouteDecisionTier::WholeDeviceUserRule,
                    matched_rule_id: Some(rule.id.clone()),
                    reason: err_reason.to_owned(),
                };
            }
        }
    }
    if let Some((_, best)) = wd_matches
        .into_iter()
        .min_by(|a, b| compare_matching_rules(*a, *b))
    {
        let target = match best.action {
            RouteRuleAction::Include => RouteDecisionTarget::SelectedProvider,
            RouteRuleAction::Exclude => RouteDecisionTarget::DirectBypass,
            RouteRuleAction::Block => RouteDecisionTarget::BlockedFailClosed,
        };
        return finalize_decision(
            query,
            ctx,
            target,
            RouteDecisionTier::WholeDeviceUserRule,
            Some(best.id.clone()),
            format!(
                "whole_device_{}:{}",
                best.action.as_str(),
                best.matcher.canonical_string()
            ),
        );
    }

    // Tier 6: Local / LAN bypass.
    if ctx.settings.local_bypass && is_builtin_local_query(domain_ref, query.ip) {
        return finalize_decision(
            query,
            ctx,
            RouteDecisionTarget::DirectBypass,
            RouteDecisionTier::LocalBypass,
            None,
            "local_lan_bypass".to_owned(),
        );
    }

    // Tier 7: Iran bypass (.ir + SHA-256 verified CountryRuleBundle).
    if ctx.settings.iran_bypass {
        let verified_bundle = match iran_bundle_verified(ctx.settings, ctx.country_bundle) {
            Ok(b) => b,
            Err(err_reason) => {
                return RouteDecision {
                    target: RouteDecisionTarget::BlockedFailClosed,
                    dns_target: DnsDecisionTarget::BlockedFailClosed,
                    winning_tier: RouteDecisionTier::IranBypass,
                    matched_rule_id: None,
                    reason: err_reason.to_owned(),
                };
            }
        };
        let is_ir_domain = domain_ref.is_some_and(|d| {
            BUILTIN_IRAN_DOMAIN_SUFFIXES
                .iter()
                .any(|s| domain_matches_suffix(d, s))
        });
        let in_bundle = verified_bundle.is_some_and(|b| b.matches_query(domain_ref, query.ip));
        if is_ir_domain || in_bundle {
            return finalize_decision(
                query,
                ctx,
                RouteDecisionTarget::DirectBypass,
                RouteDecisionTier::IranBypass,
                None,
                if is_ir_domain {
                    "iran_bypass_ir_tld".to_owned()
                } else {
                    "iran_bypass_verified_bundle".to_owned()
                },
            );
        }
    }

    // Tier 8: App / Group / Whole-Device default policy.
    if let Some(scope_def) = ctx.scope_default {
        let (target, reason) = match scope_def {
            ScopeDefaultDecision::SelectedProvider => (
                RouteDecisionTarget::SelectedProvider,
                "scope_default_provider".to_owned(),
            ),
            ScopeDefaultDecision::DirectBypass => (
                RouteDecisionTarget::DirectBypass,
                "scope_default_direct".to_owned(),
            ),
            ScopeDefaultDecision::BlockedFailClosed => (
                RouteDecisionTarget::BlockedFailClosed,
                "scope_default_blocked_fail_closed".to_owned(),
            ),
        };
        return finalize_decision(
            query,
            ctx,
            target,
            RouteDecisionTier::ScopeDefault,
            None,
            reason,
        );
    }

    // Tier 9: Mode default (Global vs IncludeOnly).
    let (target, reason) = match ctx.settings.mode {
        RouteRuleMode::Global => {
            if ctx.provider_verdict.is_some() {
                (
                    RouteDecisionTarget::SelectedProvider,
                    "mode_default_global_provider".to_owned(),
                )
            } else {
                (
                    RouteDecisionTarget::DirectBypass,
                    "mode_default_global_unconfigured_direct".to_owned(),
                )
            }
        }
        RouteRuleMode::IncludeOnly => (
            RouteDecisionTarget::DirectBypass,
            "mode_default_include_only_direct".to_owned(),
        ),
    };
    finalize_decision(
        query,
        ctx,
        target,
        RouteDecisionTier::ModeDefault,
        None,
        reason,
    )
}

fn cidr_v4_overlaps(a_net: Ipv4Addr, a_p: u8, b_net: Ipv4Addr, b_p: u8) -> bool {
    let min_p = a_p.min(b_p);
    ip_in_cidr_v4(a_net, b_net, min_p) && ip_in_cidr_v4(b_net, a_net, min_p)
}

fn cidr_v6_overlaps(a_net: Ipv6Addr, a_p: u8, b_net: Ipv6Addr, b_p: u8) -> bool {
    let min_p = a_p.min(b_p);
    ip_in_cidr_v6(a_net, b_net, min_p) && ip_in_cidr_v6(b_net, a_net, min_p)
}

fn matcher_subsumes(broader: &RouteMatcher, narrower: &RouteMatcher) -> bool {
    match (broader, narrower) {
        (RouteMatcher::Any, _) => true,
        (RouteMatcher::DomainExact(a), RouteMatcher::DomainExact(b)) => a == b,
        (
            RouteMatcher::DomainSuffix(a),
            RouteMatcher::DomainExact(b) | RouteMatcher::DomainSuffix(b),
        ) => domain_matches_suffix(b, a),
        (
            RouteMatcher::DomainKeyword(a),
            RouteMatcher::DomainExact(b)
            | RouteMatcher::DomainSuffix(b)
            | RouteMatcher::DomainKeyword(b),
        ) => b.contains(a.as_str()),
        (
            RouteMatcher::IpCidrV4 {
                network: a_net,
                prefix_len: a_p,
            },
            RouteMatcher::IpCidrV4 {
                network: b_net,
                prefix_len: b_p,
            },
        ) => *a_p <= *b_p && ip_in_cidr_v4(*b_net, *a_net, *a_p),
        (
            RouteMatcher::IpCidrV6 {
                network: a_net,
                prefix_len: a_p,
            },
            RouteMatcher::IpCidrV6 {
                network: b_net,
                prefix_len: b_p,
            },
        ) => *a_p <= *b_p && ip_in_cidr_v6(*b_net, *a_net, *a_p),
        (RouteMatcher::CountryRuleSet(a), RouteMatcher::CountryRuleSet(b)) => a == b,
        (
            RouteMatcher::CountryRuleSet(cc),
            RouteMatcher::DomainExact(d) | RouteMatcher::DomainSuffix(d),
        ) if cc == "IR" => BUILTIN_IRAN_DOMAIN_SUFFIXES
            .iter()
            .any(|s| domain_matches_suffix(d, s)),
        _ => false,
    }
}

fn scope_covers(outer: &RouteRuleScope, inner: &RouteRuleScope) -> bool {
    match (outer, inner) {
        (RouteRuleScope::WholeDevice, _) => true,
        (RouteRuleScope::ApplicationGroup(a), RouteRuleScope::ApplicationGroup(b)) => a == b,
        (RouteRuleScope::Application(a), RouteRuleScope::Application(b)) => a == b,
        _ => false,
    }
}

fn matcher_targets_loopback(matcher: &RouteMatcher) -> bool {
    match matcher {
        RouteMatcher::DomainExact(d) | RouteMatcher::DomainSuffix(d) => {
            domain_matches_suffix(d, "localhost")
        }
        RouteMatcher::IpCidrV4 {
            network,
            prefix_len,
        } => cidr_v4_overlaps(*network, *prefix_len, Ipv4Addr::new(127, 0, 0, 0), 8),
        RouteMatcher::IpCidrV6 {
            network,
            prefix_len,
        } => cidr_v6_overlaps(*network, *prefix_len, Ipv6Addr::LOCALHOST, 128),
        _ => false,
    }
}

fn matcher_targets_non_loopback_local(matcher: &RouteMatcher) -> bool {
    match matcher {
        RouteMatcher::DomainExact(d) | RouteMatcher::DomainSuffix(d) => {
            !domain_matches_suffix(d, "localhost")
                && BUILTIN_LOCAL_DOMAIN_SUFFIXES
                    .iter()
                    .any(|s| domain_matches_suffix(d, s) || domain_matches_suffix(s, d))
        }
        RouteMatcher::IpCidrV4 {
            network,
            prefix_len,
        } => BUILTIN_LOCAL_IPV4_CIDRS
            .iter()
            .filter(|c| **c != "127.0.0.0/8")
            .any(|c| {
                parse_ipv4_cidr(c)
                    .is_ok_and(|(l_net, l_p)| cidr_v4_overlaps(*network, *prefix_len, l_net, l_p))
            }),
        RouteMatcher::IpCidrV6 {
            network,
            prefix_len,
        } => BUILTIN_LOCAL_IPV6_CIDRS
            .iter()
            .filter(|c| **c != "::1/128")
            .any(|c| {
                parse_ipv6_cidr(c)
                    .is_ok_and(|(l_net, l_p)| cidr_v6_overlaps(*network, *prefix_len, l_net, l_p))
            }),
        _ => false,
    }
}

fn matcher_targets_iran(matcher: &RouteMatcher) -> bool {
    match matcher {
        RouteMatcher::CountryRuleSet(cc) => cc == "IR",
        RouteMatcher::DomainExact(d) | RouteMatcher::DomainSuffix(d) => {
            BUILTIN_IRAN_DOMAIN_SUFFIXES
                .iter()
                .any(|s| domain_matches_suffix(d, s))
        }
        _ => false,
    }
}

pub fn detect_route_rule_conflicts(
    settings: &RouteRuleSettings,
    rules: &[RouteRule],
) -> Vec<RouteRuleConflict> {
    let mut conflicts = Vec::new();
    let active: Vec<&RouteRule> = rules.iter().filter(|r| r.enabled).collect();

    for (idx, r1) in active.iter().enumerate() {
        if r1.action != RouteRuleAction::Exclude && matcher_targets_loopback(&r1.matcher) {
            conflicts.push(RouteRuleConflict {
                kind: RouteRuleConflictKind::LoopbackProtectedOverride,
                severity: RuleConflictSeverity::Error,
                primary_rule_id: Some(r1.id.clone()),
                secondary_rule_id: None,
                summary: format!(
                    "Rule {} attempts to {} protected loopback destination {}",
                    r1.id,
                    r1.action.as_str(),
                    r1.matcher.canonical_string()
                ),
            });
        } else if settings.local_bypass
            && r1.action != RouteRuleAction::Exclude
            && matcher_targets_non_loopback_local(&r1.matcher)
        {
            conflicts.push(RouteRuleConflict {
                kind: RouteRuleConflictKind::OverridesLocalBypass,
                severity: RuleConflictSeverity::Warning,
                primary_rule_id: Some(r1.id.clone()),
                secondary_rule_id: None,
                summary: format!(
                    "Rule {} ({}) overrides built-in local/LAN bypass for {}",
                    r1.id,
                    r1.action.as_str(),
                    r1.matcher.canonical_string()
                ),
            });
        }

        if settings.iran_bypass
            && r1.action != RouteRuleAction::Exclude
            && matcher_targets_iran(&r1.matcher)
        {
            conflicts.push(RouteRuleConflict {
                kind: RouteRuleConflictKind::OverridesIranBypass,
                severity: RuleConflictSeverity::Warning,
                primary_rule_id: Some(r1.id.clone()),
                secondary_rule_id: None,
                summary: format!(
                    "Rule {} ({}) overrides Iran bypass for {}",
                    r1.id,
                    r1.action.as_str(),
                    r1.matcher.canonical_string()
                ),
            });
        }

        if settings.dns_strategy == DnsRuleStrategy::BlockAll
            && r1.action == RouteRuleAction::Include
            && matches!(
                r1.matcher,
                RouteMatcher::DomainExact(_)
                    | RouteMatcher::DomainSuffix(_)
                    | RouteMatcher::DomainKeyword(_)
                    | RouteMatcher::CountryRuleSet(_)
            )
        {
            conflicts.push(RouteRuleConflict {
                kind: RouteRuleConflictKind::DnsLeakConflict,
                severity: RuleConflictSeverity::Error,
                primary_rule_id: Some(r1.id.clone()),
                secondary_rule_id: None,
                summary: format!(
                    "Domain Include rule {} conflicts with dns_strategy=block_all",
                    r1.matcher.canonical_string()
                ),
            });
        }

        if settings.mode == RouteRuleMode::IncludeOnly
            && r1.action == RouteRuleAction::Exclude
            && matches!(r1.scope, RouteRuleScope::WholeDevice)
            && !active.iter().any(|inc| {
                inc.id != r1.id
                    && inc.action == RouteRuleAction::Include
                    && matches!(inc.scope, RouteRuleScope::WholeDevice)
                    && matcher_subsumes(&inc.matcher, &r1.matcher)
            })
        {
            conflicts.push(RouteRuleConflict {
                kind: RouteRuleConflictKind::ShadowedRule,
                severity: RuleConflictSeverity::Warning,
                primary_rule_id: Some(r1.id.clone()),
                secondary_rule_id: None,
                summary: format!(
                    "Whole-device Exclude rule {} has no broader Include rule under include_only mode",
                    r1.matcher.canonical_string()
                ),
            });
        }

        for r2 in active.iter().skip(idx + 1) {
            if r1.scope == r2.scope && r1.matcher == r2.matcher {
                if r1.action == r2.action {
                    conflicts.push(RouteRuleConflict {
                        kind: RouteRuleConflictKind::DuplicateRule,
                        severity: RuleConflictSeverity::Warning,
                        primary_rule_id: Some(r1.id.clone()),
                        secondary_rule_id: Some(r2.id.clone()),
                        summary: format!(
                            "Duplicate {} rule for {} in scope {}",
                            r1.action.as_str(),
                            r1.matcher.canonical_string(),
                            r1.scope.canonical_tag()
                        ),
                    });
                } else {
                    conflicts.push(RouteRuleConflict {
                        kind: RouteRuleConflictKind::ContradictoryAction,
                        severity: RuleConflictSeverity::Error,
                        primary_rule_id: Some(r1.id.clone()),
                        secondary_rule_id: Some(r2.id.clone()),
                        summary: format!(
                            "Contradictory actions ({} vs {}) for {} in scope {}",
                            r1.action.as_str(),
                            r2.action.as_str(),
                            r1.matcher.canonical_string(),
                            r1.scope.canonical_tag()
                        ),
                    });
                }
                continue;
            }

            if r1.action == RouteRuleAction::Block
                && r2.action != RouteRuleAction::Block
                && scope_covers(&r1.scope, &r2.scope)
                && matcher_subsumes(&r1.matcher, &r2.matcher)
            {
                conflicts.push(RouteRuleConflict {
                    kind: RouteRuleConflictKind::ShadowedRule,
                    severity: RuleConflictSeverity::Warning,
                    primary_rule_id: Some(r1.id.clone()),
                    secondary_rule_id: Some(r2.id.clone()),
                    summary: format!(
                        "Block rule {} shadows {} rule {}",
                        r1.matcher.canonical_string(),
                        r2.action.as_str(),
                        r2.matcher.canonical_string()
                    ),
                });
            } else if r2.action == RouteRuleAction::Block
                && r1.action != RouteRuleAction::Block
                && scope_covers(&r2.scope, &r1.scope)
                && matcher_subsumes(&r2.matcher, &r1.matcher)
            {
                conflicts.push(RouteRuleConflict {
                    kind: RouteRuleConflictKind::ShadowedRule,
                    severity: RuleConflictSeverity::Warning,
                    primary_rule_id: Some(r2.id.clone()),
                    secondary_rule_id: Some(r1.id.clone()),
                    summary: format!(
                        "Block rule {} shadows {} rule {}",
                        r2.matcher.canonical_string(),
                        r1.action.as_str(),
                        r1.matcher.canonical_string()
                    ),
                });
            } else if r1.scope == r2.scope && r1.action == r2.action {
                if matcher_subsumes(&r1.matcher, &r2.matcher) {
                    conflicts.push(RouteRuleConflict {
                        kind: RouteRuleConflictKind::ShadowedRule,
                        severity: RuleConflictSeverity::Warning,
                        primary_rule_id: Some(r1.id.clone()),
                        secondary_rule_id: Some(r2.id.clone()),
                        summary: format!(
                            "Rule {} already covers same-action rule {}",
                            r1.matcher.canonical_string(),
                            r2.matcher.canonical_string()
                        ),
                    });
                } else if matcher_subsumes(&r2.matcher, &r1.matcher) {
                    conflicts.push(RouteRuleConflict {
                        kind: RouteRuleConflictKind::ShadowedRule,
                        severity: RuleConflictSeverity::Warning,
                        primary_rule_id: Some(r2.id.clone()),
                        secondary_rule_id: Some(r1.id.clone()),
                        summary: format!(
                            "Rule {} already covers same-action rule {}",
                            r2.matcher.canonical_string(),
                            r1.matcher.canonical_string()
                        ),
                    });
                }
            }
        }
    }

    if settings.mode == RouteRuleMode::IncludeOnly {
        let has_ip_include = active.iter().any(|r| {
            r.action == RouteRuleAction::Include
                && matches!(
                    r.matcher,
                    RouteMatcher::IpCidrV4 { .. } | RouteMatcher::IpCidrV6 { .. }
                )
        });
        let has_domain_include = active.iter().any(|r| {
            r.action == RouteRuleAction::Include
                && matches!(
                    r.matcher,
                    RouteMatcher::DomainExact(_)
                        | RouteMatcher::DomainSuffix(_)
                        | RouteMatcher::DomainKeyword(_)
                )
        });
        if has_ip_include && !has_domain_include {
            conflicts.push(RouteRuleConflict {
                kind: RouteRuleConflictKind::DnsLeakConflict,
                severity: RuleConflictSeverity::Warning,
                primary_rule_id: None,
                secondary_rule_id: None,
                summary: "IncludeOnly mode has IP/CIDR Include rules without domain Include rules; hostname DNS cannot attest included destinations".to_owned(),
            });
        }
        if settings.dns_strategy == DnsRuleStrategy::ProviderOnly {
            conflicts.push(RouteRuleConflict {
                kind: RouteRuleConflictKind::DnsLeakConflict,
                severity: RuleConflictSeverity::Warning,
                primary_rule_id: None,
                secondary_rule_id: None,
                summary: "dns_strategy=provider_only in include_only mode sends excluded/direct DNS queries through the selected provider".to_owned(),
            });
        }
    }

    conflicts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::models::TrafficCapabilities;

    fn rule_id(n: u8) -> String {
        format!("{n:032x}")
    }

    #[test]
    fn parser_sanitizes_urls_canonicalizes_cidrs_and_rejects_credentials() {
        assert_eq!(
            parse_route_matcher("https://API.OpenAI.COM/").unwrap(),
            RouteMatcher::DomainSuffix("api.openai.com".into())
        );
        assert_eq!(
            parse_route_matcher("*.Example.IR.").unwrap(),
            RouteMatcher::DomainSuffix("example.ir".into())
        );
        assert_eq!(
            parse_route_matcher("198.51.100.77/24").unwrap(),
            RouteMatcher::IpCidrV4 {
                network: Ipv4Addr::new(198, 51, 100, 0),
                prefix_len: 24,
            }
        );
        assert_eq!(
            parse_route_matcher("2001:db8:cafe::99/48").unwrap(),
            RouteMatcher::IpCidrV6 {
                network: "2001:db8:cafe::".parse().unwrap(),
                prefix_len: 48,
            }
        );
        assert_eq!(
            parse_route_matcher("exact:Sub.Example.Com").unwrap(),
            RouteMatcher::DomainExact("sub.example.com".into())
        );
        assert_eq!(
            parse_route_matcher("keyword:ChatGPT").unwrap(),
            RouteMatcher::DomainKeyword("chatgpt".into())
        );
        assert_eq!(
            parse_route_matcher("country:ir").unwrap(),
            RouteMatcher::CountryRuleSet("IR".into())
        );

        assert!(parse_route_matcher("https://user:secret@example.com").is_err());
        assert!(parse_route_matcher("https://example.com/path/secret").is_err());
        assert!(parse_route_matcher("https://example.com/?token=abc").is_err());
        assert!(parse_route_matcher("0.0.0.0/0").is_err());
        assert!(parse_route_matcher("::/0").is_err());
        assert!(parse_route_matcher("bad domain").is_err());

        let invalid_wd_any = RouteRule {
            id: rule_id(1),
            priority: 10,
            enabled: true,
            scope: RouteRuleScope::WholeDevice,
            matcher: RouteMatcher::Any,
            action: RouteRuleAction::Include,
            note: None,
        };
        assert!(invalid_wd_any.validate().is_err());
    }

    #[test]
    fn nine_tier_precedence_bundle_digest_and_capability_gating() {
        let mut settings = RouteRuleSettings::default_settings();
        settings.iran_bypass = true;
        settings.dns_strategy = DnsRuleStrategy::SplitByRule;

        let bundle = CountryRuleBundle {
            country_code: "IR".into(),
            domain_suffixes: vec!["shaparak.ir".into(), "banktest.com".into()],
            ipv4_cidrs: vec![(Ipv4Addr::new(5, 160, 0, 0), 16)],
            ipv6_cidrs: vec![("2001:db8:98::".parse().unwrap(), 64)],
        };
        let digest = bundle.canonical_sha256_hex();
        settings.iran_bundle_sha256 = Some(digest);

        let rules = vec![
            RouteRule {
                id: rule_id(1),
                priority: 10,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::DomainSuffix("banktest.com".into()),
                action: RouteRuleAction::Include,
                note: None,
            },
            RouteRule {
                id: rule_id(2),
                priority: 20,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::IpCidrV4 {
                    network: Ipv4Addr::new(198, 51, 100, 0),
                    prefix_len: 24,
                },
                action: RouteRuleAction::Exclude,
                note: None,
            },
            RouteRule {
                id: rule_id(3),
                priority: 30,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::IpCidrV4 {
                    network: Ipv4Addr::new(198, 51, 100, 42),
                    prefix_len: 32,
                },
                action: RouteRuleAction::Include,
                note: None,
            },
            RouteRule {
                id: rule_id(4),
                priority: 40,
                enabled: true,
                scope: RouteRuleScope::Application("chatgpt.desktop".into()),
                matcher: RouteMatcher::DomainExact("banktest.com".into()),
                action: RouteRuleAction::Exclude,
                note: None,
            },
            RouteRule {
                id: rule_id(5),
                priority: 50,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::IpCidrV4 {
                    network: Ipv4Addr::new(198, 51, 100, 250),
                    prefix_len: 32,
                },
                action: RouteRuleAction::Block,
                note: None,
            },
        ];

        let caps = TrafficCapabilities {
            ipv6: false,
            quic: false,
            ..TrafficCapabilities::ALL
        };
        let verdict = super::super::evaluate_traffic_capabilities(
            TrafficCapabilities::ALL,
            caps,
            super::super::DnsPolicyMode::ProviderOnly,
        );
        let ctx = RouteEvaluationContext {
            settings: &settings,
            rules: &rules,
            country_bundle: Some(&bundle),
            scope_default: Some(ScopeDefaultDecision::SelectedProvider),
            provider_verdict: Some(verdict),
        };

        // Engine bypass > everything.
        let engine_d = evaluate_route_decision(
            &RouteQuery {
                domain: None,
                ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250))),
                port: Some(443),
                is_udp: false,
                is_dns: false,
                app_id: Some("chatgpt.desktop".into()),
                group_id: None,
                is_engine_process: true,
            },
            &ctx,
        );
        assert_eq!(engine_d.target, RouteDecisionTarget::EngineBypassDirect);
        assert_eq!(engine_d.winning_tier, RouteDecisionTier::EngineBypass);

        // Explicit Block beats SplitTunnel/WholeDevice/Include.
        let block_d = evaluate_route_decision(
            &RouteQuery {
                domain: None,
                ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250))),
                port: Some(443),
                is_udp: false,
                is_dns: false,
                app_id: None,
                group_id: None,
                is_engine_process: false,
            },
            &ctx,
        );
        assert_eq!(block_d.target, RouteDecisionTarget::BlockedFailClosed);
        assert_eq!(block_d.winning_tier, RouteDecisionTier::ExplicitBlock);

        // Narrower /32 Include beats /24 Exclude.
        let narrow_d = evaluate_route_decision(
            &RouteQuery {
                domain: None,
                ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
                port: Some(443),
                is_udp: false,
                is_dns: false,
                app_id: None,
                group_id: None,
                is_engine_process: false,
            },
            &ctx,
        );
        assert_eq!(narrow_d.target, RouteDecisionTarget::SelectedProvider);
        assert_eq!(narrow_d.dns_target, DnsDecisionTarget::ProviderDns);

        // App split-tunnel beats WholeDevice Include AND overrides Iran bypass order cleanly.
        let app_d = evaluate_route_decision(
            &RouteQuery {
                domain: Some("banktest.com".into()),
                ip: None,
                port: Some(53),
                is_udp: true,
                is_dns: true,
                app_id: Some("chatgpt.desktop".into()),
                group_id: None,
                is_engine_process: false,
            },
            &ctx,
        );
        assert_eq!(app_d.target, RouteDecisionTarget::DirectBypass);
        assert_eq!(app_d.dns_target, DnsDecisionTarget::LocalBootstrapDns);
        assert_eq!(app_d.winning_tier, RouteDecisionTier::SplitTunnelScopeRule);

        // Iran bundle IPv4 match -> DirectBypass.
        let iran_d = evaluate_route_decision(
            &RouteQuery {
                domain: Some("example.ir".into()),
                ip: Some(IpAddr::V4(Ipv4Addr::new(5, 160, 12, 5))),
                port: Some(443),
                is_udp: false,
                is_dns: false,
                app_id: None,
                group_id: None,
                is_engine_process: false,
            },
            &ctx,
        );
        assert_eq!(iran_d.target, RouteDecisionTarget::DirectBypass);
        assert_eq!(iran_d.winning_tier, RouteDecisionTier::IranBypass);

        // Unsupported IPv6 fails closed (never falls back to direct!).
        let v6_d = evaluate_route_decision(
            &RouteQuery {
                domain: Some("foreign.example.org".into()),
                ip: Some(IpAddr::V6("2001:db8:42::10".parse().unwrap())),
                port: Some(443),
                is_udp: false,
                is_dns: false,
                app_id: None,
                group_id: None,
                is_engine_process: false,
            },
            &ctx,
        );
        assert_eq!(v6_d.target, RouteDecisionTarget::BlockedFailClosed);
        assert_eq!(v6_d.dns_target, DnsDecisionTarget::BlockedFailClosed);

        // Tampered Iran bundle fails closed at IranBypass tier.
        let mut tampered_bundle = bundle.clone();
        tampered_bundle.domain_suffixes.push("evil.example".into());
        let tampered_ctx = RouteEvaluationContext {
            country_bundle: Some(&tampered_bundle),
            ..ctx
        };
        let tampered_d = evaluate_route_decision(
            &RouteQuery {
                domain: Some("unknown.example.com".into()),
                ip: None,
                port: Some(443),
                is_udp: false,
                is_dns: false,
                app_id: None,
                group_id: None,
                is_engine_process: false,
            },
            &tampered_ctx,
        );
        assert_eq!(tampered_d.target, RouteDecisionTarget::BlockedFailClosed);
        assert_eq!(tampered_d.reason, "iran_bundle_unverified");
    }

    #[test]
    fn conflict_detector_reports_all_conflict_classes() {
        let settings = RouteRuleSettings {
            revision: 1,
            mode: RouteRuleMode::IncludeOnly,
            local_bypass: true,
            iran_bypass: true,
            dns_strategy: DnsRuleStrategy::BlockAll,
            iran_bundle_sha256: None,
        };
        let rules = vec![
            RouteRule {
                id: rule_id(1),
                priority: 10,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::IpCidrV4 {
                    network: Ipv4Addr::new(127, 0, 0, 0),
                    prefix_len: 8,
                },
                action: RouteRuleAction::Include,
                note: None,
            },
            RouteRule {
                id: rule_id(2),
                priority: 20,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::IpCidrV4 {
                    network: Ipv4Addr::new(192, 168, 1, 0),
                    prefix_len: 24,
                },
                action: RouteRuleAction::Include,
                note: None,
            },
            RouteRule {
                id: rule_id(3),
                priority: 30,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::DomainSuffix("example.ir".into()),
                action: RouteRuleAction::Include,
                note: None,
            },
            RouteRule {
                id: rule_id(4),
                priority: 40,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::DomainSuffix("example.ir".into()),
                action: RouteRuleAction::Exclude,
                note: None,
            },
            RouteRule {
                id: rule_id(5),
                priority: 50,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::DomainSuffix("dup.example.com".into()),
                action: RouteRuleAction::Include,
                note: None,
            },
            RouteRule {
                id: rule_id(6),
                priority: 60,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::DomainSuffix("dup.example.com".into()),
                action: RouteRuleAction::Include,
                note: None,
            },
            RouteRule {
                id: rule_id(7),
                priority: 70,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::IpCidrV4 {
                    network: Ipv4Addr::new(198, 51, 100, 0),
                    prefix_len: 24,
                },
                action: RouteRuleAction::Block,
                note: None,
            },
            RouteRule {
                id: rule_id(8),
                priority: 80,
                enabled: true,
                scope: RouteRuleScope::WholeDevice,
                matcher: RouteMatcher::IpCidrV4 {
                    network: Ipv4Addr::new(198, 51, 100, 10),
                    prefix_len: 32,
                },
                action: RouteRuleAction::Include,
                note: None,
            },
        ];

        let detected = detect_route_rule_conflicts(&settings, &rules);
        let kinds: Vec<RouteRuleConflictKind> = detected.iter().map(|c| c.kind).collect();
        assert!(kinds.contains(&RouteRuleConflictKind::LoopbackProtectedOverride));
        assert!(kinds.contains(&RouteRuleConflictKind::OverridesLocalBypass));
        assert!(kinds.contains(&RouteRuleConflictKind::OverridesIranBypass));
        assert!(kinds.contains(&RouteRuleConflictKind::ContradictoryAction));
        assert!(kinds.contains(&RouteRuleConflictKind::DuplicateRule));
        assert!(kinds.contains(&RouteRuleConflictKind::ShadowedRule));
        assert!(kinds.contains(&RouteRuleConflictKind::DnsLeakConflict));
    }
}
