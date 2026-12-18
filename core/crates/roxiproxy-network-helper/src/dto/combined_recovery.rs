use crate::models::RouteKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CombinedRecoveryRequest {
    pub key: RouteKey,
    pub allowed_uid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CombinedRecoveryStatus {
    ReleasedEmptyAssociatedScope,
    RetiredPriorBoot,
    AlreadyReleased,
}
