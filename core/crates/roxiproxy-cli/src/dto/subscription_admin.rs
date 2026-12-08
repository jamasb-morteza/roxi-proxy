use roxiproxy_core::providers::dto::{
    SubscriptionHistory, SubscriptionMetadata, SubscriptionPage, SubscriptionRefreshPreview,
    SubscriptionRefreshReceipt,
};
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub enum SubscriptionAdminResponse {
    Initialized {
        schema_version: u32,
    },
    Subscription(SubscriptionMetadata),
    Page(SubscriptionPage),
    History(SubscriptionHistory),
    RefreshPreview(SubscriptionRefreshPreview),
    Refreshed(SubscriptionRefreshReceipt),
    Deleted {
        id: String,
        revision: u64,
        state: &'static str,
    },
}
