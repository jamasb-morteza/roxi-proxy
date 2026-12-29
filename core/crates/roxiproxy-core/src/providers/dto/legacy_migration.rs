use crate::providers::models::{
    ApplicationCompatibility, ApplicationMode, EngineId, Protocol, RouteRuleAction, RouteRuleMode,
    Security, Transport,
};
use serde::{Deserialize, Serialize};

pub const MAX_LEGACY_STATE_BYTES: usize = 4 * 1024 * 1024;
pub const LEGACY_MIGRATION_SCHEMA_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyItemStatus {
    Create,
    AlreadyMigrated,
    UnsupportedNeedsReview,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyProfilePreviewDto {
    pub legacy_id_hash: String,
    pub profile_id: String,
    pub label: String,
    pub engine: Option<EngineId>,
    pub protocol: Option<Protocol>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub transport: Option<Transport>,
    pub security: Option<Security>,
    pub has_credential: bool,
    pub vless_encryption: bool,
    pub status: LegacyItemStatus,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyGroupPreviewDto {
    pub kind: String,
    pub group_id: String,
    pub label: String,
    pub member_count: usize,
    pub skipped_member_count: usize,
    pub policy_profile_id: Option<String>,
    pub policy_mode: Option<ApplicationMode>,
    pub policy_compatibility: Option<ApplicationCompatibility>,
    pub status: LegacyItemStatus,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyAppPreviewDto {
    pub app_id: String,
    pub label_override: Option<String>,
    pub group_id: Option<String>,
    pub policy_profile_id: Option<String>,
    pub policy_mode: Option<ApplicationMode>,
    pub policy_compatibility: Option<ApplicationCompatibility>,
    pub has_legacy_system_rule: bool,
    pub status: LegacyItemStatus,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyRulePreviewDto {
    pub kind: String,
    pub item_id: String,
    pub action: Option<RouteRuleAction>,
    pub matcher: Option<String>,
    pub mode: Option<RouteRuleMode>,
    pub iran_bypass: Option<bool>,
    pub profile_id: Option<String>,
    pub status: LegacyItemStatus,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyWarningDto {
    pub code: String,
    pub scope: String,
    pub count: usize,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyMigrationCountsDto {
    pub create: usize,
    pub already_migrated: usize,
    pub unsupported_needs_review: usize,
    pub conflicts: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyMigrationPreviewDto {
    pub schema_version: u8,
    pub source_sha256: String,
    pub source_bytes: usize,
    pub existing_schema_version: u32,
    pub profiles: Vec<LegacyProfilePreviewDto>,
    pub groups: Vec<LegacyGroupPreviewDto>,
    pub apps: Vec<LegacyAppPreviewDto>,
    pub rules: Vec<LegacyRulePreviewDto>,
    pub warnings: Vec<LegacyWarningDto>,
    pub counts: LegacyMigrationCountsDto,
    pub review_token: String,
    pub can_apply: bool,
    pub writes_performed: bool,
    pub legacy_untouched: bool,
    pub runtime_ready: bool,
    pub execution_authorized: bool,
    pub host_network_mutated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyMigrationReceiptDto {
    pub schema_version: u8,
    pub source_sha256: String,
    pub review_token: String,
    pub backup_dir: Option<String>,
    pub target_schema_version: u32,
    pub created_profiles: usize,
    pub created_profile_groups: usize,
    pub created_app_groups: usize,
    pub created_apps: usize,
    pub updated_whole_device_policy: bool,
    pub updated_route_rule_settings: bool,
    pub created_route_rules: usize,
    pub already_migrated: usize,
    pub unsupported_needs_review: usize,
    pub warnings: Vec<LegacyWarningDto>,
    pub legacy_untouched: bool,
    pub runtime_ready: bool,
    pub execution_authorized: bool,
    pub host_network_mutated: bool,
}
