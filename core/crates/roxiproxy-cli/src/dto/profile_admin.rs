use roxiproxy_core::providers::dto::{MetadataPreview, ProfileMetadata};
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub enum ProfileAdminResponse {
    Profile(ProfileMetadata),
    Preview(MetadataPreview),
    Deleted {
        id: String,
        revision: u64,
        state: &'static str,
    },
}
