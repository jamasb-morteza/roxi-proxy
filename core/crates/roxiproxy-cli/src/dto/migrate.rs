use roxiproxy_core::providers::dto::{LegacyMigrationPreviewDto, LegacyMigrationReceiptDto};
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MigrateResponse {
    Preview(Box<LegacyMigrationPreviewDto>),
    Applied(Box<LegacyMigrationReceiptDto>),
}
