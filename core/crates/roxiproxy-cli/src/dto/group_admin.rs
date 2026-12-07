use roxiproxy_core::providers::dto::{GroupMetadata, GroupPage};
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub enum GroupAdminResponse {
    Initialized {
        schema_version: u32,
    },
    Group(GroupMetadata),
    Page(GroupPage),
    Deleted {
        id: String,
        revision: u64,
        state: &'static str,
    },
}
