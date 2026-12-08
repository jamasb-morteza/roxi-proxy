use super::{Destination, ProfileId};
use crate::providers::errors::ProviderError;

#[derive(Debug, Clone)]
pub struct SessionProbeScope {
    pub profile_id: ProfileId,
    pub revision: u64,
    pub instance_id: ProfileId,
    pub incarnation: ProfileId,
    pub destination: Destination,
}
impl SessionProbeScope {
    pub fn new(
        profile_id: ProfileId,
        revision: u64,
        instance_id: &str,
        incarnation: &str,
        destination: Destination,
    ) -> Result<Self, ProviderError> {
        if revision == 0 || revision > i64::MAX as u64 {
            return Err(ProviderError::InvalidField("revision"));
        }
        Ok(Self {
            profile_id,
            revision,
            instance_id: ProfileId::parse(instance_id)?,
            incarnation: ProfileId::parse(incarnation)?,
            destination,
        })
    }
}
