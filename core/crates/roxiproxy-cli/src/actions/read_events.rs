use crate::{
    adapters::{RuntimeInspection, inspect_runtime},
    dto::{ErrorResponse, EventsResponse},
};
use roxiproxy_core::{config::load_config, paths::AppPaths};
use roxiproxy_ipc::{adapters::EventClient, dto::DaemonPhase, errors::IpcError};
use std::time::Duration;

pub async fn read_events(
    paths: &AppPaths,
    count: u8,
    wait_ms: u64,
) -> Result<EventsResponse, ErrorResponse> {
    let config = load_config(&paths.config_file()).map_err(ErrorResponse::from)?;
    let RuntimeInspection::Socket(socket) = inspect_runtime(paths) else {
        return Err(ErrorResponse {
            code: "EVENT_SOCKET_UNAVAILABLE",
            message: "A private daemon socket is required".into(),
        });
    };
    let mut client = EventClient::subscribe(&socket, Duration::from_millis(config.ipc_timeout_ms))
        .await
        .map_err(ipc_error)?;
    let mut events = vec![client.snapshot().clone()];
    // Bound the entire collection, not each individual event.
    tokio::time::timeout(Duration::from_millis(wait_ms), async {
        while events.len() < usize::from(count)
            && events
                .last()
                .is_some_and(|e| e.phase != DaemonPhase::Stopping)
        {
            events.push(
                client
                    .next_event(Duration::from_millis(wait_ms))
                    .await
                    .map_err(ipc_error)?,
            );
        }
        Ok::<_, ErrorResponse>(())
    })
    .await
    .map_err(|_| ipc_error(IpcError::Timeout))??;
    let cancelled = if events
        .last()
        .is_some_and(|e| e.phase == DaemonPhase::Stopping)
    {
        false
    } else {
        client.cancel().await.map_err(ipc_error)?;
        true
    };
    Ok(EventsResponse { events, cancelled })
}

fn ipc_error(error: IpcError) -> ErrorResponse {
    use roxiproxy_ipc::dto::RemoteErrorCode;
    let code = match error {
        IpcError::Timeout => "IPC_TIMEOUT",
        IpcError::Remote(RemoteErrorCode::IncompatibleVersion) => "INCOMPATIBLE_VERSION",
        IpcError::Remote(RemoteErrorCode::EventGap) => "EVENT_GAP",
        IpcError::Remote(RemoteErrorCode::SubscriptionLimit) => "SUBSCRIPTION_LIMIT",
        IpcError::Remote(RemoteErrorCode::LeaseExpired) => "LEASE_EXPIRED",
        _ => "EVENT_IPC_ERROR",
    };
    ErrorResponse {
        code,
        message: error.to_string(),
    }
}
