use crate::providers::models::ProfileSpec;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataReimportInput {
    pub schema_version: u16,
    pub updates: Vec<MetadataReimportEntry>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataReimportEntry {
    pub id: String,
    pub expected_revision: u64,
    pub spec: ProfileSpec,
}
#[derive(Debug, Serialize)]
pub struct MetadataReimportRow {
    pub index: usize,
    pub id: String,
    pub revision: u64,
    pub changed: bool,
    pub endpoint_changed: bool,
    pub has_credential: bool,
}
#[derive(Debug, Serialize)]
pub struct MetadataReimportPreview {
    pub schema_version: u16,
    pub rows: Vec<MetadataReimportRow>,
    pub review_token: String,
    pub writes_performed: bool,
    pub runtime_ready: bool,
}
#[derive(Debug, Serialize)]
pub struct MetadataReimportReceipt {
    pub schema_version: u16,
    pub updated: Vec<super::ImportedMetadata>,
    pub unchanged: usize,
    pub runtime_ready: bool,
}
