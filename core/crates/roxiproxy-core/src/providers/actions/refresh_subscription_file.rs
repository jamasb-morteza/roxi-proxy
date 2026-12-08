use crate::providers::{
    actions::{apply_subscription_refresh, preview_subscription_refresh},
    adapters::read_metadata_source,
    dto::{SubscriptionRefreshPreview, SubscriptionRefreshReceipt},
    errors::ProviderError,
};
use std::path::Path;

pub fn preview_subscription_file(
    data: &Path,
    path: &Path,
) -> Result<SubscriptionRefreshPreview, ProviderError> {
    preview_subscription_refresh(data, &read_metadata_source(path)?)
}
pub fn apply_subscription_file(
    data: &Path,
    path: &Path,
    token: &str,
    consent: bool,
) -> Result<SubscriptionRefreshReceipt, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    apply_subscription_refresh(data, &read_metadata_source(path)?, token, consent)
}
