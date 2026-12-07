use crate::providers::{errors::ProviderError, models::ProfileId};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GroupId(String);
impl GroupId {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        ProfileId::parse(value)?;
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileGroup {
    pub id: GroupId,
    pub revision: u64,
    pub label: String,
    pub members: Vec<ProfileId>,
}
pub const MAX_GROUP_MEMBERS: usize = 128;
pub const MAX_GROUPS: u32 = 1024;
pub fn validate_group_label(label: &str) -> Result<(), ProviderError> {
    if label.trim().is_empty() || label.len() > 160 || label.chars().any(char::is_control) {
        return Err(ProviderError::InvalidField("group_label"));
    }
    Ok(())
}
