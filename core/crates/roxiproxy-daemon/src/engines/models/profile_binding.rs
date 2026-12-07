use roxiproxy_core::providers::models::{Profile, ProfileId, Protocol};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileBinding {
    pub profile_id: ProfileId,
    pub revision: u64,
    pub protocol: Protocol,
}
impl ProfileBinding {
    pub fn from_profile(profile: &Profile) -> Self {
        Self {
            profile_id: profile.id.clone(),
            revision: profile.revision,
            protocol: profile.spec.protocol,
        }
    }
}
