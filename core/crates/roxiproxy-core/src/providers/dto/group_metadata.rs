use crate::providers::models::ProfileGroup;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct GroupMetadata {
    pub id: String,
    pub revision: u64,
    pub label: String,
    pub members: Vec<String>,
}
impl From<ProfileGroup> for GroupMetadata {
    fn from(group: ProfileGroup) -> Self {
        Self {
            id: group.id.as_str().into(),
            revision: group.revision,
            label: group.label,
            members: group
                .members
                .into_iter()
                .map(|p| p.as_str().into())
                .collect(),
        }
    }
}
#[derive(Debug, Serialize)]
pub struct GroupPage {
    pub groups: Vec<GroupMetadata>,
    pub next_after: Option<String>,
}
