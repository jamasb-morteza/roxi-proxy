use roxiproxy_core::providers::dto::{MetadataImportReceipt, MetadataPreview, ProfileMetadata};
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub enum ProfileAdminResponse {
    Profile(ProfileMetadata),
    Preview(MetadataPreview),
    Imported(MetadataImportReceipt),
    Deleted {
        id: String,
        revision: u64,
        state: &'static str,
    },
}
