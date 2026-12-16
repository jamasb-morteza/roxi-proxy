use roxiproxy_core::providers::dto::{
    DetachedReferences, RefreshSchedule, SavedRefreshPolicy, SubscriptionHistory,
    SubscriptionImportPreview, SubscriptionImportReceipt, SubscriptionMetadata, SubscriptionPage,
    SubscriptionRefreshPreview, SubscriptionRefreshReceipt,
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
    Schedule(RefreshSchedule),
    Policy(SavedRefreshPolicy),
    Detached(DetachedReferences),
    RefreshPreview(SubscriptionRefreshPreview),
    Refreshed(SubscriptionRefreshReceipt),
    ImportPreview(SubscriptionImportPreview),
    Imported(SubscriptionImportReceipt),
    Deleted {
        id: String,
        revision: u64,
        state: &'static str,
    },
}
