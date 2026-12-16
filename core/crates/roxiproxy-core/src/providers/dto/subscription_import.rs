use serde::Serialize;

pub const MAX_SUBSCRIPTION_IMPORT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionImportState {
    Added,
    Repeated,
}

/// Sanitized review row. Authentication IDs and encryption keys are never
/// returned to the caller.
#[derive(Debug, Serialize)]
pub struct SubscriptionImportRow {
    pub index: usize,
    pub label: String,
    pub engine: &'static str,
    pub protocol: &'static str,
    pub host: String,
    pub port: u16,
    pub vless_encryption: bool,
    pub state: SubscriptionImportState,
}

#[derive(Debug, Serialize)]
pub struct SubscriptionImportPreview {
    pub schema_version: u16,
    pub rows: Vec<SubscriptionImportRow>,
    pub review_token: String,
    pub existing_profiles: usize,
    pub writes_performed: bool,
    pub runtime_ready: bool,
}

#[derive(Debug, Serialize)]
pub struct ImportedSubscriptionProfile {
    pub index: usize,
    pub id: String,
    pub revision: u64,
}

#[derive(Debug, Serialize)]
pub struct SubscriptionImportReceipt {
    pub schema_version: u16,
    pub imported: Vec<ImportedSubscriptionProfile>,
    pub skipped_repeated: usize,
    pub runtime_ready: bool,
}
