use roxiproxy_core::providers::dto::{
    MetadataImportReceipt, MetadataPreview, MetadataReimportPreview, MetadataReimportReceipt,
    ProfileMetadata,
};
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub enum ProfileAdminResponse {
    Profile(ProfileMetadata),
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
