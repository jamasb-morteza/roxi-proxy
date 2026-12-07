use crate::providers::{
    errors::ProviderError,
    models::{GroupId, ProfileGroup, ProfileId},
};
pub trait GroupRepository {
    fn create_group(&mut self, label: &str) -> Result<ProfileGroup, ProviderError>;
    fn get_group(&self, id: &GroupId) -> Result<ProfileGroup, ProviderError>;
    fn list_groups(
        &self,
        limit: u16,
        after: Option<&GroupId>,
    ) -> Result<Vec<ProfileGroup>, ProviderError>;
    fn rename_group(
        &mut self,
        id: &GroupId,
        revision: u64,
        label: &str,
    ) -> Result<ProfileGroup, ProviderError>;
    fn replace_members(
        &mut self,
        id: &GroupId,
        revision: u64,
        members: &[ProfileId],
    ) -> Result<ProfileGroup, ProviderError>;
    fn delete_group(&mut self, id: &GroupId, revision: u64) -> Result<(), ProviderError>;
}
