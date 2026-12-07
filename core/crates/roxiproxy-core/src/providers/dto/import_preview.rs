use crate::providers::models::ProfileSpec;
use serde::{Deserialize, Serialize};

pub const MAX_PREVIEW_BYTES: usize = 65_536;
pub const MAX_PREVIEW_ROWS: usize = 128;

/// Structural metadata only. Never accepts connection URLs or credentials.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataPreviewInput {
    pub schema_version: u16,
    pub profiles: Vec<ProfileSpec>,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MetadataPreviewState {
    NewMetadata,
    SimilarMetadata,
    RepeatedMetadata,
    Invalid,
}
#[derive(Debug, Serialize)]
pub struct MetadataPreviewRow {
    pub index: usize,
    pub state: MetadataPreviewState,
    pub existing_matches: usize,
    pub repeated_from: Option<usize>,
    pub error_code: Option<&'static str>,
}
#[derive(Debug, Serialize)]
pub struct MetadataPreview {
    pub schema_version: u16,
    pub rows: Vec<MetadataPreviewRow>,
    pub existing_profiles: usize,
    pub storage_initialized: bool,
    pub writes_performed: bool,
    pub runtime_ready: bool,
}
