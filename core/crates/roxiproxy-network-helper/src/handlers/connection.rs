use crate::{actions::dispatch, errors::HelperError, models::Owner};
use roxiproxy_ipc::{
    adapters::{read_frame, write_frame},
    dto::NetworkHelperRequest,
};
use std::time::Duration;
use tokio::net::UnixStream;

pub async fn serve_connection(mut stream: UnixStream, allowed_uid: u32) -> Result<(), HelperError> {
    let credentials = stream.peer_cred()?;
    let owner = Owner::authenticate(
        credentials.uid(),
        credentials.pid().and_then(|pid| u32::try_from(pid).ok()),
        allowed_uid,
    )
    .ok_or(HelperError::Unauthorized)?;
    let limit = Duration::from_secs(2);
    let request: NetworkHelperRequest = read_frame(&mut stream, limit).await?;
    write_frame(&mut stream, &dispatch(owner, request), limit).await?;
    Ok(())
}
