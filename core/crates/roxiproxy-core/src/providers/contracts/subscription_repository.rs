use crate::providers::{
    errors::ProviderError,
    models::{Subscription, SubscriptionId, SubscriptionReference},
};

pub trait SubscriptionRepository {
    fn create_subscription(&mut self, label: &str) -> Result<Subscription, ProviderError>;
    fn get_subscription(&self, id: &SubscriptionId) -> Result<Subscription, ProviderError>;
    fn list_subscriptions(
        &self,
        limit: u16,
        after: Option<&SubscriptionId>,
    ) -> Result<Vec<Subscription>, ProviderError>;
    fn rename_subscription(
        &mut self,
        id: &SubscriptionId,
        revision: u64,
        label: &str,
    ) -> Result<Subscription, ProviderError>;
    fn replace_subscription_references(
        &mut self,
        id: &SubscriptionId,
        revision: u64,
        references: &[SubscriptionReference],
    ) -> Result<Subscription, ProviderError>;
    fn delete_subscription(
        &mut self,
        id: &SubscriptionId,
        revision: u64,
    ) -> Result<(), ProviderError>;
}
