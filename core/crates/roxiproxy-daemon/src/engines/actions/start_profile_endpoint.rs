//! Starts or idempotently reuses a persistent owner-only local loopback mixed
//! (`HTTP CONNECT` + `SOCKS5`) endpoint for a saved Core profile
//! (`native`, `openssh`, `sing-box`, or `xray`).
use crate::engines::{
    actions::{start_saved_external, start_saved_ssh},
    adapters::local_mixed_proxy::{LocalMixedProxy, MixedEndpointEntry, MixedUpstream},
    handlers::DaemonInstanceControl,
    models::{InstanceId, InstanceState},
};
use ring::rand::{SecureRandom, SystemRandom};
use roxiproxy_core::providers::{
    adapters::native::NativeConnector,
    contracts::ProfileRepository,
    models::{EngineId, ProfileId, Protocol},
    repositories::SqliteProfiles,
};
use roxiproxy_ipc::dto::{ProfileEndpointInfo, RemoteErrorCode};
use std::time::{Duration, Instant};

const STARTUP_BUDGET: Duration = Duration::from_secs(12);
const PERSISTENT_RETRIES: u8 = 2;
const MAX_TOTAL_ENDPOINTS: usize = 16;

fn new_instance_id() -> Result<InstanceId, RemoteErrorCode> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| RemoteErrorCode::DiagnosticStartFailed)?;
    InstanceId::parse(&hex::encode(bytes)).map_err(|_| RemoteErrorCode::DiagnosticStartFailed)
}

fn protocol_name(protocol: Protocol) -> String {
    format!("{protocol:?}").to_ascii_lowercase()
}

pub async fn start_profile_endpoint(
    control: &DaemonInstanceControl,
    profile_id_raw: &str,
    revision: u64,
) -> Result<ProfileEndpointInfo, RemoteErrorCode> {
    let data = control
        .profile_data
        .clone()
        .ok_or(RemoteErrorCode::ProfileStoreUnavailable)?;
    let profile_id =
        ProfileId::parse(profile_id_raw).map_err(|_| RemoteErrorCode::InvalidRequest)?;

    let (profile, credential) = tokio::task::spawn_blocking(move || {
        let repo = SqliteProfiles::open_existing(&data)
            .map_err(|_| RemoteErrorCode::ProfileStoreUnavailable)?;
        let profile = repo
            .get(&profile_id)
            .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
        if profile.revision != revision {
            return Err(RemoteErrorCode::ConnectionIdentityMismatch);
        }
        let credential = if profile.spec.engine == EngineId::Native && profile.has_credential {
            repo.credential(&profile_id, revision)
                .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?
        } else {
            None
        };
        Ok::<_, RemoteErrorCode>((profile, credential))
    })
    .await
    .map_err(|_| RemoteErrorCode::ProfileStoreUnavailable)??;

    // Native (`socks5` / `http` / `https`) runs inside the daemon behind an
    // owner-only loopback mixed (`HTTP CONNECT` + `SOCKS5`) proxy, keeping
    // encrypted credentials strictly in daemon memory.
    if profile.spec.engine == EngineId::Native {
        NativeConnector::validate(&profile, credential.as_ref())
            .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
        {
            let mixed = control.mixed_endpoints.lock().await;
            if let Some((id, entry)) = mixed.iter().find(|(_, e)| {
                e.upstream_instance.is_none()
                    && e.profile_id == profile.id
                    && e.revision == revision
            }) {
                let port = entry.proxy.port();
                return Ok(ProfileEndpointInfo {
                    instance_id: id.as_str().to_owned(),
                    profile_id: profile.id.as_str().to_owned(),
                    revision,
                    engine: profile.spec.engine.as_str().to_owned(),
                    protocol: protocol_name(profile.spec.protocol),
                    listen_addr: format!("127.0.0.1:{port}"),
                    port,
                    reused: true,
                });
            }
        }
        let sup_count = control.supervisor.lock().await.snapshots().len();
        let native_count = control
            .mixed_endpoints
            .lock()
            .await
            .values()
            .filter(|e| e.upstream_instance.is_none())
            .count();
        if sup_count + native_count >= MAX_TOTAL_ENDPOINTS {
            return Err(RemoteErrorCode::DiagnosticCapacity);
        }
        let proxy = LocalMixedProxy::bind(MixedUpstream::native(profile.clone(), credential))
            .await
            .map_err(|_| RemoteErrorCode::DiagnosticStartFailed)?;
        let port = proxy.port();
        let id = new_instance_id()?;
        let incarnation = new_instance_id()?;
        control.mixed_endpoints.lock().await.insert(
            id.clone(),
            MixedEndpointEntry {
                incarnation,
                profile_id: profile.id.clone(),
                revision,
                engine: EngineId::Native,
                protocol: profile.spec.protocol,
                upstream_instance: None,
                upstream_port: None,
                proxy,
            },
        );
        return Ok(ProfileEndpointInfo {
            instance_id: id.as_str().to_owned(),
            profile_id: profile.id.as_str().to_owned(),
            revision,
            engine: EngineId::Native.as_str().to_owned(),
            protocol: protocol_name(profile.spec.protocol),
            listen_addr: format!("127.0.0.1:{port}"),
            port,
            reused: false,
        });
    }

    // Reuse an already-verified supervised instance for the exact (profile_id, revision).
    let existing = {
        let mut supervisor = control.supervisor.lock().await;
        supervisor.tick().await;
        supervisor
            .snapshots()
            .into_iter()
            .find(|s| {
                s.profile
                    .as_ref()
                    .is_some_and(|p| p.profile_id == profile.id && p.revision == revision)
                    && s.state == InstanceState::EndpointVerified
                    && s.endpoint.is_some()
            })
            .map(|s| (s.id, s.incarnation, s.engine, s.endpoint.expect("checked")))
    };

    let (id, incarnation, engine, upstream_addr, reused_upstream) = match existing {
        Some((id, inc, eng, addr)) => (id, inc, eng, addr, true),
        None => {
            let id = new_instance_id()?;
            let data = control
                .profile_data
                .clone()
                .ok_or(RemoteErrorCode::ProfileStoreUnavailable)?;
            let start_res = {
                let mut supervisor = control.supervisor.lock().await;
                match profile.spec.engine {
                    EngineId::OpenSsh => start_saved_ssh(
                        &mut supervisor,
                        &data,
                        id.clone(),
                        &profile.id,
                        revision,
                        PERSISTENT_RETRIES,
                        true,
                    ),
                    EngineId::SingBox | EngineId::Xray => {
                        start_saved_external(
                            &mut supervisor,
                            &data,
                            id.clone(),
                            &profile.id,
                            revision,
                            PERSISTENT_RETRIES,
                            true,
                        )
                        .await
                    }
                    _ => return Err(RemoteErrorCode::InvalidRequest),
                }
            };
            if let Err(err) = start_res {
                return Err(match err {
                    crate::engines::errors::SupervisorError::Capacity => {
                        RemoteErrorCode::DiagnosticCapacity
                    }
                    crate::engines::errors::SupervisorError::Lease
                    | crate::engines::errors::SupervisorError::EngineVersionMismatch => {
                        RemoteErrorCode::DiagnosticProfileUnavailable
                    }
                    _ => RemoteErrorCode::DiagnosticStartFailed,
                });
            }

            let deadline = Instant::now() + STARTUP_BUDGET;
            let resolved = loop {
                let state = {
                    let mut supervisor = control.supervisor.lock().await;
                    supervisor.tick().await;
                    supervisor
                        .snapshots()
                        .into_iter()
                        .find(|s| s.id == id)
                        .map(|s| (s.state, s.endpoint, s.incarnation, s.engine))
                };
                match state {
                    Some((InstanceState::EndpointVerified, Some(addr), inc, eng)) => {
                        break Some((addr, inc, eng));
                    }
                    Some((InstanceState::Failed | InstanceState::Stopping, _, _, _)) | None => {
                        break None;
                    }
                    _ if Instant::now() >= deadline => break None,
                    _ => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            };
            match resolved {
                Some((addr, inc, eng)) => (id, inc, eng, addr, false),
                None => {
                    let mut supervisor = control.supervisor.lock().await;
                    let _ = supervisor.stop(&id);
                    return Err(RemoteErrorCode::DiagnosticNotReady);
                }
            }
        }
    };

    // `sing-box` already binds a native `mixed` (HTTP CONNECT + SOCKS5) inbound.
    // Wrap `openssh` and `xray` behind `LocalMixedProxy` so clients like Codex CLI
    // that require HTTP CONNECT work identically across every engine.
    let (port, reused) = if matches!(engine, EngineId::OpenSsh | EngineId::Xray) {
        let mut mixed = control.mixed_endpoints.lock().await;
        if let Some(entry) = mixed.get(&id)
            && entry.upstream_port == Some(upstream_addr.port())
        {
            (entry.proxy.port(), reused_upstream)
        } else {
            let upstream = MixedUpstream::loopback_socks5(upstream_addr)
                .map_err(|_| RemoteErrorCode::DiagnosticStartFailed)?;
            let proxy = LocalMixedProxy::bind(upstream)
                .await
                .map_err(|_| RemoteErrorCode::DiagnosticStartFailed)?;
            let port = proxy.port();
            mixed.insert(
                id.clone(),
                MixedEndpointEntry {
                    incarnation,
                    profile_id: profile.id.clone(),
                    revision,
                    engine,
                    protocol: profile.spec.protocol,
                    upstream_instance: Some(id.clone()),
                    upstream_port: Some(upstream_addr.port()),
                    proxy,
                },
            );
            (port, false)
        }
    } else {
        (upstream_addr.port(), reused_upstream)
    };

    Ok(ProfileEndpointInfo {
        instance_id: id.as_str().to_owned(),
        profile_id: profile.id.as_str().to_owned(),
        revision,
        engine: engine.as_str().to_owned(),
        protocol: protocol_name(profile.spec.protocol),
        listen_addr: format!("127.0.0.1:{port}"),
        port,
        reused,
    })
}
