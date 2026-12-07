use crate::{
    adapters::{BoundSocket, InstanceLock, prepare_runtime},
    dto::DaemonOptions,
    errors::DaemonError,
};
use roxiproxy_ipc::{dto::DaemonPhase, services::EventBus};
use std::future::Future;
use tokio::{task::JoinSet, time::timeout};

pub async fn serve_daemon(
    options: DaemonOptions,
    shutdown: impl Future<Output = ()>,
) -> Result<(), DaemonError> {
    prepare_runtime(&options.runtime_dir)?;
    let _lock = InstanceLock::acquire(&options.runtime_dir)?;
    let socket = BoundSocket::bind(&options.runtime_dir.join("core.sock")).await?;
    let mut tasks = JoinSet::new();
    let events = EventBus::new();
    tokio::pin!(shutdown);
    tracing::info!(max_connections = options.max_connections, "daemon ready");
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if result.is_err() { tracing::warn!("IPC session task failed"); }
                events.publish(DaemonPhase::Ready, tasks.len());
            }
            accepted = socket.listener.accept(), if tasks.len() < options.max_connections => {
                let (stream, _) = accepted?;
                let deadline = options.session_timeout;
                let bus = events.clone();
                tasks.spawn(async move {
                    if let Err(error) = roxiproxy_ipc::handlers::serve_connection_with_events(stream, deadline, bus).await {
                        tracing::debug!(error = %error, "IPC session ended");
                    }
                });
                events.publish(DaemonPhase::Ready, tasks.len());
            }
        }
    }
    tracing::info!("daemon shutting down");
    events.publish(DaemonPhase::Stopping, tasks.len());
    // Stop accepting, remove the owned socket, then drain in-flight sessions.
    drop(socket);
    if timeout(options.shutdown_grace, async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    tracing::info!("daemon stopped");
    Ok(())
}
