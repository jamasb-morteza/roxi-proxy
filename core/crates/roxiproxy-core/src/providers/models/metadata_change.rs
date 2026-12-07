use super::{ProfileId, ProfileSpec};

/// Validated replacement of structural metadata; never carries authentication.
pub(crate) struct MetadataChange {
    pub index: usize,
    pub id: ProfileId,
    pub expected_revision: u64,
    pub spec: ProfileSpec,
}
