use super::ArtifactEntry;
use crate::models::EngineKind;
use serde::{Deserialize, Serialize};
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineManifest {
    pub schema_version: u32,
    pub product: String,
    pub engine: EngineKind,
    pub version: String,
    pub target: String,
    pub key_id: String,
    pub artifact: ArtifactEntry,
}
