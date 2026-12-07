use roxiproxy_core::providers::dto::ProfileMetadata;
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub enum ProfileAdminResponse {
    Profile(ProfileMetadata),
    Deleted {
        id: String,
        revision: u64,
        state: &'static str,
    },
}
