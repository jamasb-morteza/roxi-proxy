//! Starts or idempotently reuses a persistent owner-only local loopback SOCKS5
//! endpoint for a saved Core profile (`openssh`, `sing-box`, or `xray`).
use crate::engines::{
    actions::{start_saved_external, start_saved_ssh},
    handlers::DaemonInstanceControl,
    models::{InstanceId, InstanceState},
};
use ring::rand::{SecureRandom, SystemRandom};
use roxiproxy_core::providers::{
    contracts::ProfileRepository,
    models::{EngineId, ProfileId, Protocol},
    repositories::SqliteProfiles,
};
use roxiproxy_ipc::dto::{ProfileEndpointInfo, RemoteErrorCode};
use std::time::{Duration, Instant};

const STARTUP_BUDGET: Duration = Duration::from_secs(12);
const PERSISTENT_RETRIES: u8 = 2;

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

    let profile = tokio::task::spawn_blocking(move || {
        let repo = SqliteProfiles::open_existing(&data)
            .map_err(|_| RemoteErrorCode::ProfileStoreUnavailable)?;
        let profile = repo
            .get(&profile_id)
            .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
        if profile.revision != revision {
            return Err(RemoteErrorCode::ConnectionIdentityMismatch);
        }
        Ok::<_, RemoteErrorCode>(profile)
    })
    .await
    .map_err(|_| RemoteErrorCode::ProfileStoreUnavailable)??;

    // Reuse an already-verified endpoint for the exact (profile_id, revision).
    {
        let mut supervisor = control.supervisor.lock().await;
        supervisor.tick().await;
        if let Some(existing) = supervisor.snapshots().into_iter().find(|s| {
            s.profile
                .as_ref()
                .is_some_and(|p| p.profile_id == profile.id && p.revision == revision)
                && s.state == InstanceState::EndpointVerified
                && s.endpoint.is_some()
        }) {
            let addr = existing.endpoint.expect("checked is_some");
            return Ok(ProfileEndpointInfo {
                instance_id: existing.id.as_str().to_owned(),
                profile_id: profile.id.as_str().to_owned(),
                revision,
                engine: existing.engine.as_str().to_owned(),
                protocol: protocol_name(profile.spec.protocol),
                listen_addr: format!("127.0.0.1:{}", addr.port()),
                port: addr.port(),
                reused: true,
            });
        }
    }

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
    let endpoint = loop {
        let state = {
            let mut supervisor = control.supervisor.lock().await;
            supervisor.tick().await;
            supervisor
                .snapshots()
                .into_iter()
                .find(|s| s.id == id)
                .map(|s| (s.state, s.endpoint))
        };
        match state {
            Some((InstanceState::EndpointVerified, Some(addr))) => break Some(addr),
            Some((InstanceState::Failed | InstanceState::Stopping, _)) | None => break None,
            _ if Instant::now() >= deadline => break None,
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };

    match endpoint {
        Some(addr) => Ok(ProfileEndpointInfo {
            instance_id: id.as_str().to_owned(),
            profile_id: profile.id.as_str().to_owned(),
            revision,
            engine: profile.spec.engine.as_str().to_owned(),
            protocol: protocol_name(profile.spec.protocol),
            listen_addr: format!("127.0.0.1:{}", addr.port()),
            port: addr.port(),
            reused: false,
        }),
        None => {
            let mut supervisor = control.supervisor.lock().await;
            let _ = supervisor.stop(&id);
            Err(RemoteErrorCode::DiagnosticNotReady)
        }
    }
}
