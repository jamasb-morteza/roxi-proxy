use crate::engines::{actions::Supervisor, handlers::DaemonInstanceControl};
use crate::{
    adapters::{BoundSocket, InstanceLock, prepare_runtime},
    dto::DaemonOptions,
    errors::DaemonError,
};
use roxiproxy_ipc::{dto::DaemonPhase, services::EventBus};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{task::JoinSet, time::timeout};

pub async fn serve_daemon(
    options: DaemonOptions,
    shutdown: impl Future<Output = ()>,
) -> Result<(), DaemonError> {
    prepare_runtime(&options.runtime_dir)?;
    let lock = InstanceLock::acquire(&options.runtime_dir)?;
    let incarnation =
        roxiproxy_core::providers::models::DaemonIncarnationHandle::publish_for_current_process(
            &options.runtime_dir,
            lock.lock_identity()?,
            None,
        )
        .map_err(|_| DaemonError::UnsafeRuntime)?;
    let socket = BoundSocket::bind(&options.runtime_dir.join("core.sock")).await?;
    let paths = roxiproxy_core::paths::AppPaths::discover()?;
    let supervisor = Supervisor::new(
        std::env::current_exe()?,
        options.runtime_dir.clone(),
        paths.providers_dir(),
    )
    .map_err(|_| DaemonError::UnsafeRuntime)?;
    let control = Arc::new(DaemonInstanceControl::with_profiles(
        supervisor,
        paths.data_dir().to_path_buf(),
    ));
    let mut monitoring = JoinSet::new();
    let helper_socket = std::path::PathBuf::from(crate::actions::HELPER_SOCKET);
    monitoring.spawn(crate::actions::monitor_network_helper(helper_socket));
    let monitor_control = control.clone();
    monitoring.spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_millis(250));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            crate::engines::actions::monitor_tick(&monitor_control).await;
        }
    });
    let mut interval = tokio::time::interval(Duration::from_millis(100));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut tasks = JoinSet::new();
    let events = EventBus::new();
    tokio::pin!(shutdown);
    tracing::info!(max_connections = options.max_connections, "daemon ready");
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            _=interval.tick()=>{control.supervisor.lock().await.tick().await;}
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if result.is_err() { tracing::warn!("IPC session task failed"); }
                events.publish(DaemonPhase::Ready, tasks.len());
            }
            accepted = socket.listener.accept(), if tasks.len() < options.max_connections => {
                let (stream, _) = accepted?;
                let deadline = options.session_timeout;
                let bus = events.clone();
                let instances=control.clone();
                tasks.spawn(async move {
                    if let Err(error) = roxiproxy_ipc::handlers::serve_connection_with_instances(stream, deadline, bus,instances).await {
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
    monitoring.abort_all();
    while monitoring.join_next().await.is_some() {}
    control.supervisor.lock().await.begin_shutdown();
    // Bound shutdown and never advertise endpoints after stop was requested.
    let _ = timeout(options.shutdown_grace, async {
        loop {
            {
                let mut supervisor = control.supervisor.lock().await;
                supervisor.tick().await;
                if supervisor.is_empty() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    if timeout(options.shutdown_grace, async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    drop(incarnation);
    drop(lock);
    tracing::info!("daemon stopped");
    Ok(())
}
