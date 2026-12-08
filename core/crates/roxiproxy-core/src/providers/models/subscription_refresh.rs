use super::ProfileId;
use super::{Profile, ProfileSpec, Subscription};
use std::collections::HashSet;

pub(crate) struct RefreshSnapshot {
    pub source: Subscription,
    pub profiles: Vec<Profile>,
    pub detached: Vec<super::SubscriptionReference>,
    pub shared: HashSet<ProfileId>,
}
pub(crate) struct RefreshItem {
    pub source_key: String,
    pub existing: Option<Profile>,
    pub reattached: bool,
    pub spec: ProfileSpec,
}
