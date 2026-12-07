use crate::{
    commands::GroupAdminCommand,
    dto::{ErrorResponse, GroupAdminResponse},
};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{
        actions::{
            create_group, delete_group, initialize_groups, list_groups, rename_group,
            replace_group_members, show_group,
        },
        errors::ProviderError,
        models::{GroupId, MAX_GROUP_MEMBERS, ProfileId},
    },
};

pub fn run(
    paths: &AppPaths,
    command: GroupAdminCommand,
) -> Result<GroupAdminResponse, ErrorResponse> {
    let data = paths.data_dir();
    use GroupAdminCommand::*;
    Ok(match command {
        Init { consent } => {
            initialize_groups(data, consent)?;
            GroupAdminResponse::Initialized { schema_version: 2 }
        }
        Create { label, consent } => {
            GroupAdminResponse::Group(create_group(data, &label, consent)?)
        }
        Show { id } => GroupAdminResponse::Group(show_group(data, &GroupId::parse(&id)?)?),
        List { limit, after } => GroupAdminResponse::Page(list_groups(
            data,
            limit,
            after.as_deref().map(GroupId::parse).transpose()?.as_ref(),
        )?),
        Rename {
            id,
            revision,
            label,
            consent,
        } => GroupAdminResponse::Group(rename_group(
            data,
            &GroupId::parse(&id)?,
            revision,
            &label,
            consent,
        )?),
        ReplaceMembers {
            id,
            revision,
            member,
            consent,
        } => {
            if !consent {
                return Err(ProviderError::ConsentRequired.into());
            }
            if member.len() > MAX_GROUP_MEMBERS {
                return Err(ProviderError::InvalidField("group_members").into());
            }
            let members = member
                .iter()
                .map(|s| ProfileId::parse(s))
                .collect::<Result<Vec<_>, _>>()?;
            GroupAdminResponse::Group(replace_group_members(
                data,
                &GroupId::parse(&id)?,
                revision,
                &members,
                consent,
            )?)
        }
        Delete {
            id,
            revision,
            consent,
        } => {
            let id = GroupId::parse(&id)?;
            delete_group(data, &id, revision, consent)?;
            GroupAdminResponse::Deleted {
                id: id.as_str().into(),
                revision,
                state: "deleted",
            }
        }
    })
}
