use roxiproxy_core::providers::dto::{
    MetadataImportReceipt, MetadataPreview, MetadataReimportPreview, MetadataReimportReceipt,
    ProbeHistory, ProfileMetadata, SessionProbeHistory,
};
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub enum ProfileAdminResponse {
    Profile(ProfileMetadata),
    Initialized {
        schema_version: u32,
    },
    ProbeHistory(Box<ProbeHistory>),
    SessionHistory(Box<SessionProbeHistory>),
    Preview(MetadataPreview),
    Imported(MetadataImportReceipt),
    ReimportPreview(MetadataReimportPreview),
    Reimported(MetadataReimportReceipt),
    Deleted {
        id: String,
        revision: u64,
        state: &'static str,
    },
}
