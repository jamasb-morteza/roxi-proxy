use super::{ApplicationGroup, ApplicationPolicy, Profile, SavedApplication};

/// Exact, point-in-time SQLite snapshot. No credential material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApplicationPreflightSnapshot {
    pub application: SavedApplication,
    pub group: Option<ApplicationGroup>,
    pub group_policy: Option<ApplicationPolicy>,
    pub selected: Profile,
}
impl ApplicationPreflightSnapshot {
    pub fn effective(&self) -> Option<&ApplicationPolicy> {
        self.group_policy
            .as_ref()
            .or(self.application.policy.as_ref())
    }
}
