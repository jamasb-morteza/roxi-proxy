use crate::providers::models::{Profile, ProfileSpec};
use serde::Serialize;

/// Local administrative metadata only; never returns vault secrets.
#[derive(Debug, Serialize)]
pub struct ProfileMetadata {
    pub id: String,
    pub revision: u64,
    pub spec: ProfileSpec,
    pub has_credential: bool,
    pub runtime_ready: bool,
}
impl From<Profile> for ProfileMetadata {
    fn from(p: Profile) -> Self {
        Self {
            id: p.id.as_str().into(),
            revision: p.revision,
            spec: p.spec,
            has_credential: p.has_credential,
            runtime_ready: false,
        }
    }
}
