use super::ArtifactEntry;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkHelperManifest {
    pub schema_version: u32,
    pub product: String,
    pub version: String,
    pub key_id: String,
    pub target: String,
    pub helper_ipc_version: u16,
    pub artifact: ArtifactEntry,
}
