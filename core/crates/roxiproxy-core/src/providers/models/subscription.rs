use crate::providers::{errors::ProviderError, models::ProfileId};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SubscriptionId(String);
impl SubscriptionId {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        ProfileId::parse(value)?;
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionReference {
    pub source_key: String,
    pub profile_id: ProfileId,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub id: SubscriptionId,
    pub revision: u64,
    pub label: String,
    pub references: Vec<SubscriptionReference>,
}
pub const MAX_SUBSCRIPTIONS: u32 = 256;
pub const MAX_SUBSCRIPTION_REFERENCES: usize = 256;

pub fn validate_source_key(value: &str) -> Result<(), ProviderError> {
    // An opaque, non-secret item identifier. URLs and arbitrary payloads
    // are not accepted as identifiers.
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ProviderError::InvalidField("source_key"));
    }
    Ok(())
}
pub fn validate_subscription_label(label: &str) -> Result<(), ProviderError> {
    if label.trim().is_empty() || label.len() > 160 || label.chars().any(char::is_control) {
        return Err(ProviderError::InvalidField("subscription_label"));
    }
    Ok(())
}
