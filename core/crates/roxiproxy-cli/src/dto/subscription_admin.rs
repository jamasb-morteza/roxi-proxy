use roxiproxy_core::providers::dto::{SubscriptionMetadata, SubscriptionPage};
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub enum SubscriptionAdminResponse {
    Initialized {
        schema_version: u32,
    },
    Subscription(SubscriptionMetadata),
    Page(SubscriptionPage),
    Deleted {
        id: String,
        revision: u64,
        state: &'static str,
    },
}
