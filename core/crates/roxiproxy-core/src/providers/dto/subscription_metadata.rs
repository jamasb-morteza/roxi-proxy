use crate::providers::models::Subscription;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct SubscriptionReferenceMetadata {
    pub source_key: String,
    pub profile_id: String,
}
#[derive(Debug, Serialize)]
pub struct SubscriptionMetadata {
    pub id: String,
    pub revision: u64,
    pub label: String,
    pub source_kind: &'static str,
    pub references: Vec<SubscriptionReferenceMetadata>,
}
impl From<Subscription> for SubscriptionMetadata {
    fn from(source: Subscription) -> Self {
        Self {
            id: source.id.as_str().into(),
            revision: source.revision,
            label: source.label,
            source_kind: "manual_metadata",
            references: source
                .references
                .into_iter()
                .map(|r| SubscriptionReferenceMetadata {
                    source_key: r.source_key,
                    profile_id: r.profile_id.as_str().into(),
                })
                .collect(),
        }
    }
}
#[derive(Debug, Serialize)]
pub struct SubscriptionPage {
    pub subscriptions: Vec<SubscriptionMetadata>,
    pub next_after: Option<String>,
}
