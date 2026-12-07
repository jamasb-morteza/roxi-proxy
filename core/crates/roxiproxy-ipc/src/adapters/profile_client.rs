use super::unix_client::{connect, exchange};
use crate::{
    PROFILE_PROTOCOL_VERSION,
    dto::{Capability, Method, PROFILE_PAGE_LIMIT, ProfilePage, Reply, Request, valid_instance_id},
    errors::IpcError,
};
use std::{path::Path, time::Duration};
use tokio::time::timeout;

pub async fn list_profiles(
    path: &Path,
    deadline: Duration,
    limit: u16,
    after: Option<&str>,
) -> Result<ProfilePage, IpcError> {
    if !(1..=PROFILE_PAGE_LIMIT).contains(&limit) || !after.is_none_or(valid_instance_id) {
        return Err(IpcError::UnexpectedResponse);
    }
    timeout(deadline, async {
        let (mut stream, peer) = connect(
            path,
            PROFILE_PROTOCOL_VERSION,
            PROFILE_PROTOCOL_VERSION,
            deadline,
        )
        .await?;
        if !peer.capabilities.contains(&Capability::ProfileInventory) {
            return Err(IpcError::UnexpectedResponse);
        }
        let reply = exchange(
            &mut stream,
            &Request {
                id: 2,
                version: peer.version,
                body: Method::ListProfiles {
                    limit,
                    after: after.map(str::to_owned),
                },
            },
            deadline,
        )
        .await?;
        match reply {
            Reply::Profiles { page } if valid_page(&page, limit, after) => Ok(page),
            _ => Err(IpcError::UnexpectedResponse),
        }
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}
fn valid_page(page: &ProfilePage, limit: u16, after: Option<&str>) -> bool {
    let mut last = after.unwrap_or("");
    if page.profiles.len() > usize::from(limit) {
        return false;
    }
    for p in &page.profiles {
        if !valid_instance_id(&p.id)
            || p.id.as_str() <= last
            || p.revision == 0
            || p.label.trim().is_empty()
            || p.label.len() > 160
            || p.label.chars().any(char::is_control)
        {
            return false;
        }
        last = &p.id;
    }
    page.next_after
        .as_deref()
        .is_none_or(|next| page.profiles.len() == usize::from(limit) && next == last)
}
