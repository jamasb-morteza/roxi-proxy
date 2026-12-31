use crate::{
    CONNECTION_PROTOCOL_VERSION, EVENT_PROTOCOL_VERSION, INSTANCE_PROTOCOL_VERSION,
    MONITOR_PROTOCOL_VERSION, NATIVE_DIAGNOSTIC_PROTOCOL_VERSION,
    PROFILE_ENDPOINT_PROTOCOL_VERSION, PROFILE_PROBE_PROTOCOL_VERSION, PROFILE_PROTOCOL_VERSION,
    actions::negotiate_version,
    adapters::{read_frame, verify_peer, write_frame},
    dto::{Capability, Method, RemoteErrorCode, Reply, Request, Response},
    errors::IpcError,
    services::{EventBus, InstanceControl},
};
use std::{sync::Arc, time::Duration};
use tokio::{net::UnixStream, time::timeout};

/// Legacy v1 handler; no event capabilities advertised.
pub async fn serve_connection(stream: UnixStream, deadline: Duration) -> Result<(), IpcError> {
    serve(stream, deadline, None, None).await
}

pub async fn serve_connection_with_events(
    stream: UnixStream,
    deadline: Duration,
    bus: EventBus,
) -> Result<(), IpcError> {
    serve(stream, deadline, Some(bus), None).await
}

pub async fn serve_connection_with_instances(
    stream: UnixStream,
    deadline: Duration,
    bus: EventBus,
    control: Arc<dyn InstanceControl>,
) -> Result<(), IpcError> {
    serve(stream, deadline, Some(bus), Some(control)).await
}

async fn serve(
    mut stream: UnixStream,
    deadline: Duration,
    bus: Option<EventBus>,
    control: Option<Arc<dyn InstanceControl>>,
) -> Result<(), IpcError> {
    // Limit handshake and initial request together. Streaming uses a separate bounded lease.
    let initial = timeout(deadline, async {
        verify_peer(&stream)?;
        let request: Request = read_frame(&mut stream, deadline).await?;
        let negotiated = match request.body {
            Method::Hello {
                min_version,
                max_version,
            } if request.id != 0 && request.version == 0 => {
                if control
                    .as_ref()
                    .is_some_and(|c| c.profile_endpoint_supported())
                    && min_version != 0
                    && min_version <= PROFILE_ENDPOINT_PROTOCOL_VERSION
                    && max_version >= PROFILE_ENDPOINT_PROTOCOL_VERSION
                {
                    Ok(PROFILE_ENDPOINT_PROTOCOL_VERSION)
                } else if control
                    .as_ref()
                    .is_some_and(|c| c.profile_probe_supported())
                    && min_version != 0
                    && min_version <= PROFILE_PROBE_PROTOCOL_VERSION
                    && max_version >= PROFILE_PROBE_PROTOCOL_VERSION
                {
                    Ok(PROFILE_PROBE_PROTOCOL_VERSION)
                } else if control.as_ref().is_some_and(|c| c.monitoring_supported())
                    && min_version != 0
                    && min_version <= MONITOR_PROTOCOL_VERSION
                    && max_version >= MONITOR_PROTOCOL_VERSION
                {
                    Ok(MONITOR_PROTOCOL_VERSION)
                } else if control
                    .as_ref()
                    .is_some_and(|c| c.native_diagnostics_supported())
                    && min_version != 0
                    && min_version <= NATIVE_DIAGNOSTIC_PROTOCOL_VERSION
                    && max_version >= NATIVE_DIAGNOSTIC_PROTOCOL_VERSION
                {
                    Ok(NATIVE_DIAGNOSTIC_PROTOCOL_VERSION)
                } else if control
                    .as_ref()
                    .is_some_and(|c| c.connection_lifecycle_supported())
                    && min_version != 0
                    && min_version <= CONNECTION_PROTOCOL_VERSION
                    && max_version >= CONNECTION_PROTOCOL_VERSION
                {
                    Ok(CONNECTION_PROTOCOL_VERSION)
                } else if control
                    .as_ref()
                    .is_some_and(|c| c.profile_inventory_supported())
                    && min_version != 0
                    && min_version <= PROFILE_PROTOCOL_VERSION
                    && max_version >= PROFILE_PROTOCOL_VERSION
                {
                    Ok(PROFILE_PROTOCOL_VERSION)
                } else if control.is_some()
                    && min_version != 0
                    && min_version <= INSTANCE_PROTOCOL_VERSION
                    && max_version >= INSTANCE_PROTOCOL_VERSION
                {
                    Ok(INSTANCE_PROTOCOL_VERSION)
                } else if bus.is_some()
                    && min_version != 0
                    && min_version <= EVENT_PROTOCOL_VERSION
                    && max_version >= EVENT_PROTOCOL_VERSION
                {
                    Ok(EVENT_PROTOCOL_VERSION)
                } else {
                    negotiate_version(min_version, max_version)
                }
            }
            Method::Hello { .. } => Err(RemoteErrorCode::InvalidRequest),
            _ => Err(RemoteErrorCode::HandshakeRequired),
        };
        let version = match negotiated {
            Ok(version) => version,
            Err(code) => {
                write_frame(
                    &mut stream,
                    &Response {
                        id: request.id,
                        body: Reply::Error { code },
                    },
                    deadline,
                )
                .await?;
                return Ok(None);
            }
        };
        let capabilities = if version == PROFILE_ENDPOINT_PROTOCOL_VERSION {
            vec![
                Capability::Ping,
                Capability::ProfileProbe,
                Capability::ProfileEndpoint,
            ]
        } else if version == PROFILE_PROBE_PROTOCOL_VERSION {
            vec![Capability::Ping, Capability::ProfileProbe]
        } else if version == MONITOR_PROTOCOL_VERSION {
            vec![Capability::Ping, Capability::NativeMonitoring]
        } else if version == NATIVE_DIAGNOSTIC_PROTOCOL_VERSION {
            vec![Capability::Ping, Capability::NativeDiagnostics]
        } else if version == CONNECTION_PROTOCOL_VERSION {
            vec![Capability::Ping, Capability::ConnectionLifecycle]
        } else if version == PROFILE_PROTOCOL_VERSION {
            vec![Capability::Ping, Capability::ProfileInventory]
        } else if version == INSTANCE_PROTOCOL_VERSION {
            vec![Capability::Ping, Capability::Instances]
        } else if version == EVENT_PROTOCOL_VERSION {
            vec![Capability::Ping, Capability::Events, Capability::Cancel]
        } else {
            vec![Capability::Ping]
        };
        write_frame(
            &mut stream,
            &Response {
                id: request.id,
                body: Reply::Hello {
                    version,
                    product: roxiproxy_core::PRODUCT_NAME.into(),
                    core_version: roxiproxy_core::CORE_VERSION.into(),
                    capabilities,
                },
            },
            deadline,
        )
        .await?;
        let next: Request = read_frame(&mut stream, deadline).await?;
        let body = if next.version != version {
            Reply::Error {
                code: RemoteErrorCode::IncompatibleVersion,
            }
        } else if next.id == 0 || next.id == request.id {
            Reply::Error {
                code: RemoteErrorCode::InvalidRequest,
            }
        } else if next.body == Method::Ping {
            Reply::Pong
        } else if version == PROFILE_ENDPOINT_PROTOCOL_VERSION {
            match &next.body {
                Method::ProbeProfile {
                    profile_id,
                    revision,
                    consent: true,
                } if crate::dto::valid_instance_id(profile_id) && *revision > 0 => {
                    return Ok(Some(PendingPostHandshake::Probe {
                        id: next.id,
                        profile_id: profile_id.clone(),
                        revision: *revision,
                    }));
                }
                Method::ProbeProfile { consent: false, .. } => Reply::Error {
                    code: RemoteErrorCode::ConsentRequired,
                },
                Method::StartProfileEndpoint {
                    profile_id,
                    revision,
                    consent: true,
                } if crate::dto::valid_instance_id(profile_id) && *revision > 0 => {
                    return Ok(Some(PendingPostHandshake::StartEndpoint {
                        id: next.id,
                        profile_id: profile_id.clone(),
                        revision: *revision,
                    }));
                }
                Method::StartProfileEndpoint { consent: false, .. } => Reply::Error {
                    code: RemoteErrorCode::ConsentRequired,
                },
                _ => Reply::Error {
                    code: RemoteErrorCode::InvalidRequest,
                },
            }
        } else if version == PROFILE_PROBE_PROTOCOL_VERSION {
            match &next.body {
                Method::ProbeProfile {
                    profile_id,
                    revision,
                    consent: true,
                } if crate::dto::valid_instance_id(profile_id) && *revision > 0 => {
                    return Ok(Some(PendingPostHandshake::Probe {
                        id: next.id,
                        profile_id: profile_id.clone(),
                        revision: *revision,
                    }));
                }
                Method::ProbeProfile { consent: false, .. } => Reply::Error {
                    code: RemoteErrorCode::ConsentRequired,
                },
                _ => Reply::Error {
                    code: RemoteErrorCode::InvalidRequest,
                },
            }
        } else if version == MONITOR_PROTOCOL_VERSION {
            let control = control.as_ref().expect("v7 requires monitoring controller");
            match &next.body {
                Method::MonitorStatus => match control.monitor_status().await {
                    Ok(status) => Reply::MonitorStatus { status },
                    Err(code) => Reply::Error { code },
                },
                Method::SetMonitor {
                    identity,
                    interval_seconds,
                    consent: true,
                } if identity.valid() && crate::dto::valid_monitor_interval(*interval_seconds) => {
                    match control.set_monitor(identity, *interval_seconds).await {
                        Ok(()) => Reply::MonitorSet {
                            identity: identity.clone(),
                            interval_seconds: *interval_seconds,
                        },
                        Err(code) => Reply::Error { code },
                    }
                }
                Method::ProbeGroup {
                    group_id,
                    revision,
                    consent: true,
                } if crate::dto::valid_instance_id(group_id) && *revision > 0 => {
                    match control.probe_group(group_id, *revision).await {
                        Ok(report) => Reply::GroupProbe { report },
                        Err(code) => Reply::Error { code },
                    }
                }
                Method::SetMonitor { consent: false, .. }
                | Method::ProbeGroup { consent: false, .. } => Reply::Error {
                    code: RemoteErrorCode::ConsentRequired,
                },
                _ => Reply::Error {
                    code: RemoteErrorCode::InvalidRequest,
                },
            }
        } else if version == NATIVE_DIAGNOSTIC_PROTOCOL_VERSION {
            let control = control.as_ref().expect("v6 requires diagnostic controller");
            match &next.body {
                Method::ListNativeDiagnostics => Reply::NativeDiagnostics {
                    sessions: control.native_diagnostics().await,
                },
                Method::StartNativeDiagnostic {
                    request,
                    consent: true,
                } if request.valid() => match control.start_native_diagnostic(request).await {
                    Ok(session) => Reply::NativeDiagnosticStarted { session },
                    Err(code) => Reply::Error { code },
                },
                Method::ProbeNativeDiagnostic {
                    identity,
                    consent: true,
                } if identity.valid() => match control.probe_native_diagnostic(identity).await {
                    Ok(()) => Reply::NativeDiagnosticProbeAccepted {
                        identity: identity.clone(),
                    },
                    Err(code) => Reply::Error { code },
                },
                Method::StopNativeDiagnostic {
                    identity,
                    consent: true,
                } if identity.valid() => match control.stop_native_diagnostic(identity).await {
                    Ok(()) => Reply::NativeDiagnosticStopAccepted {
                        identity: identity.clone(),
                    },
                    Err(code) => Reply::Error { code },
                },
                Method::StartNativeDiagnostic { consent: false, .. }
                | Method::ProbeNativeDiagnostic { consent: false, .. }
                | Method::StopNativeDiagnostic { consent: false, .. } => Reply::Error {
                    code: RemoteErrorCode::ConsentRequired,
                },
                _ => Reply::Error {
                    code: RemoteErrorCode::InvalidRequest,
                },
            }
        } else if version == CONNECTION_PROTOCOL_VERSION {
            let control = control.as_ref().expect("v5 requires lifecycle controller");
            match &next.body {
                Method::ListConnections => Reply::Connections {
                    connections: control.connections().await,
                },
                Method::StopConnection {
                    identity,
                    consent: true,
                } if identity.valid() => match control.stop_connection(identity).await {
                    Ok(()) => Reply::ConnectionStopAccepted {
                        identity: identity.clone(),
                    },
                    Err(code) => Reply::Error { code },
                },
                Method::StopConnection { consent: false, .. } => Reply::Error {
                    code: RemoteErrorCode::ConsentRequired,
                },
                _ => Reply::Error {
                    code: RemoteErrorCode::InvalidRequest,
                },
            }
        } else if version == PROFILE_PROTOCOL_VERSION {
            let control = control.as_ref().expect("v4 requires profile inventory");
            match &next.body {
                Method::ListProfiles { limit, after }
                    if (1..=crate::dto::PROFILE_PAGE_LIMIT).contains(limit)
                        && after.as_deref().is_none_or(crate::dto::valid_instance_id) =>
                {
                    match control.profiles(*limit, after.as_deref()).await {
                        Ok(page) => Reply::Profiles { page },
                        Err(code) => Reply::Error { code },
                    }
                }
                _ => Reply::Error {
                    code: RemoteErrorCode::InvalidRequest,
                },
            }
        } else if version == INSTANCE_PROTOCOL_VERSION {
            let control = control.as_ref().expect("v3 requires instance control");
            match &next.body {
                Method::ListInstances => Reply::Instances {
                    instances: control.list().await,
                },
                Method::StopInstance { instance_id }
                    if crate::dto::valid_instance_id(instance_id) =>
                {
                    match control.stop(instance_id).await {
                        Ok(()) => Reply::InstanceStopAccepted {
                            instance_id: instance_id.clone(),
                        },
                        Err(code) => Reply::Error { code },
                    }
                }
                _ => Reply::Error {
                    code: RemoteErrorCode::InvalidRequest,
                },
            }
        } else if next.body == Method::Subscribe && version == EVENT_PROTOCOL_VERSION {
            return Ok(Some(PendingPostHandshake::Subscribe {
                id: next.id,
                hello_id: request.id,
            }));
        } else {
            Reply::Error {
                code: RemoteErrorCode::InvalidRequest,
            }
        };
        write_frame(&mut stream, &Response { id: next.id, body }, deadline).await?;
        Ok::<_, IpcError>(None)
    })
    .await
    .map_err(|_| IpcError::Timeout)??;
    match initial {
        Some(PendingPostHandshake::Subscribe { id, hello_id }) => {
            super::serve_subscription::serve_subscription(
                stream,
                deadline,
                id,
                hello_id,
                bus.expect("v2 requires event bus"),
            )
            .await?;
        }
        Some(PendingPostHandshake::Probe {
            id,
            profile_id,
            revision,
        }) => {
            let control = control.expect("v8 requires profile probe controller");
            let probe_budget = Duration::from_secs(20);
            let body =
                match timeout(probe_budget, control.probe_profile(&profile_id, revision)).await {
                    Ok(Ok(report)) => Reply::ProfileProbe { report },
                    Ok(Err(code)) => Reply::Error { code },
                    Err(_) => Reply::Error {
                        code: RemoteErrorCode::DiagnosticNotReady,
                    },
                };
            write_frame(&mut stream, &Response { id, body }, deadline).await?;
        }
        Some(PendingPostHandshake::StartEndpoint {
            id,
            profile_id,
            revision,
        }) => {
            let control = control.expect("v9 requires profile endpoint controller");
            let budget = Duration::from_secs(20);
            let body = match timeout(
                budget,
                control.start_profile_endpoint(&profile_id, revision),
            )
            .await
            {
                Ok(Ok(endpoint)) => Reply::ProfileEndpoint { endpoint },
                Ok(Err(code)) => Reply::Error { code },
                Err(_) => Reply::Error {
                    code: RemoteErrorCode::DiagnosticNotReady,
                },
            };
            write_frame(&mut stream, &Response { id, body }, deadline).await?;
        }
        None => {}
    }
    Ok(())
}

enum PendingPostHandshake {
    Subscribe {
        id: u64,
        hello_id: u64,
    },
    Probe {
        id: u64,
        profile_id: String,
        revision: u64,
    },
    StartEndpoint {
        id: u64,
        profile_id: String,
        revision: u64,
    },
}
