use crate::providers::{
    errors::ProviderError,
    models::{Credential, Profile, ProfileId, ProfileSpec},
};
pub enum CredentialChange<'a> {
    Keep,
    Replace(&'a Credential),
    Remove,
}
pub trait ProfileRepository {
    fn create(
        &mut self,
        spec: &ProfileSpec,
        secret: Option<&Credential>,
    ) -> Result<Profile, ProviderError>;
    fn get(&self, id: &ProfileId) -> Result<Profile, ProviderError>;
    fn list(&self, limit: u16, after: Option<&ProfileId>) -> Result<Vec<Profile>, ProviderError>;
    fn update(
        &mut self,
        id: &ProfileId,
        expected_revision: u64,
        spec: &ProfileSpec,
        secret: CredentialChange<'_>,
    ) -> Result<Profile, ProviderError>;
    fn delete(&mut self, id: &ProfileId, expected_revision: u64) -> Result<(), ProviderError>;
    fn credential(
        &self,
        id: &ProfileId,
        expected_revision: u64,
    ) -> Result<Option<Credential>, ProviderError>;
}
