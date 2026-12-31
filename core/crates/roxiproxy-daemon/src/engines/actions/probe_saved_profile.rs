//! Real end-to-end saved-profile HTTPS probe through Native, OpenSSH, or signed external engines.
//! Spawns ephemeral supervised instances with `retries: 0`, probes `www.gstatic.com:443`,
//! and always stops/cleans up the ephemeral instance before returning.
use crate::engines::{
    actions::{start_saved_external, start_saved_ssh},
    handlers::DaemonInstanceControl,
    models::{InstanceId, InstanceState},
};
use ring::rand::{SecureRandom, SystemRandom};
use roxiproxy_core::providers::{
    actions::probe_native,
    contracts::ProfileRepository,
    models::{
        Destination, EngineId, Profile, ProfileId, ProfileSpec, Protocol, Security, Transport,
    },
    repositories::SqliteProfiles,
};
use roxiproxy_ipc::dto::{ProfileProbeReport, RemoteErrorCode};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_PROBE_HOST: &str = "example.com";
const DEFAULT_PROBE_PORT: u16 = 443;
const STARTUP_BUDGET: Duration = Duration::from_secs(10);
const PROBE_BUDGET: Duration = Duration::from_secs(7);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn ephemeral_id() -> Result<InstanceId, RemoteErrorCode> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| RemoteErrorCode::DiagnosticStartFailed)?;
    InstanceId::parse(&hex::encode(bytes)).map_err(|_| RemoteErrorCode::DiagnosticStartFailed)
}

fn protocol_name(protocol: Protocol) -> String {
    format!("{protocol:?}").to_ascii_lowercase()
}

fn failure_report(
    profile: &Profile,
    destination: &Destination,
    latency_ms: u64,
    error_code: &str,
) -> ProfileProbeReport {
    ProfileProbeReport {
        profile_id: profile.id.as_str().to_owned(),
        revision: profile.revision,
        engine: profile.spec.engine.as_str().to_owned(),
        protocol: protocol_name(profile.spec.protocol),
        destination: destination.authority(),
        success: false,
        status: None,
        latency_ms,
        checked_at_ms: now_ms(),
        route_verified: false,
        error_code: Some(error_code.to_owned()),
    }
}

pub async fn probe_saved_profile(
    control: &DaemonInstanceControl,
    profile_id_raw: &str,
    revision: u64,
) -> Result<ProfileProbeReport, RemoteErrorCode> {
    let data = control
        .profile_data
        .clone()
        .ok_or(RemoteErrorCode::ProfileStoreUnavailable)?;
    let profile_id =
        ProfileId::parse(profile_id_raw).map_err(|_| RemoteErrorCode::InvalidRequest)?;
    let destination = Destination::new(DEFAULT_PROBE_HOST, DEFAULT_PROBE_PORT)
        .map_err(|_| RemoteErrorCode::InvalidRequest)?;

    let (profile, credential) = tokio::task::spawn_blocking(move || {
        let repo = SqliteProfiles::open_existing(&data)
            .map_err(|_| RemoteErrorCode::ProfileStoreUnavailable)?;
        let profile = repo
            .get(&profile_id)
            .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
        if profile.revision != revision {
            return Err(RemoteErrorCode::ConnectionIdentityMismatch);
        }
        let credential = if profile.has_credential {
            repo.credential(&profile_id, revision)
                .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?
        } else {
            None
        };
        Ok::<_, RemoteErrorCode>((profile, credential))
    })
    .await
    .map_err(|_| RemoteErrorCode::ProfileStoreUnavailable)??;

    let started = Instant::now();
    if profile.spec.engine == EngineId::Native {
        return Ok(
            match probe_native(
                &profile,
                credential.as_ref(),
                &destination,
                PROBE_BUDGET,
                true,
            )
            .await
            {
                Ok(r) => ProfileProbeReport {
                    profile_id: profile.id.as_str().to_owned(),
                    revision: profile.revision,
                    engine: profile.spec.engine.as_str().to_owned(),
                    protocol: protocol_name(profile.spec.protocol),
                    destination: r.destination,
                    success: r.response_success,
                    status: Some(r.status),
                    latency_ms: r.latency_ms,
                    checked_at_ms: r.checked_at_ms,
                    route_verified: r.route_verified,
                    error_code: if r.response_success {
                        None
                    } else {
                        Some("PROBE_HTTP_FAILED".to_owned())
                    },
                },
                Err(err) => failure_report(
                    &profile,
                    &destination,
                    started.elapsed().as_millis() as u64,
                    err.code(),
                ),
            },
        );
    }

    let id = ephemeral_id()?;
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
                0,
                true,
            ),
            EngineId::SingBox | EngineId::Xray => {
                start_saved_external(
                    &mut supervisor,
                    &data,
                    id.clone(),
                    &profile.id,
                    revision,
                    0,
                    true,
                )
                .await
            }
            _ => {
                return Ok(failure_report(
                    &profile,
                    &destination,
                    started.elapsed().as_millis() as u64,
                    "UNSUPPORTED_PROVIDER",
                ));
            }
        }
    };
    if let Err(err) = start_res {
        let code = match err {
            crate::engines::errors::SupervisorError::Lease
            | crate::engines::errors::SupervisorError::EngineVersionMismatch => {
                "ENGINE_NOT_INSTALLED"
            }
            crate::engines::errors::SupervisorError::Capacity => "SUPERVISOR_CAPACITY",
            _ => "PROXY_CONNECT_FAILED",
        };
        return Ok(failure_report(
            &profile,
            &destination,
            started.elapsed().as_millis() as u64,
            code,
        ));
    }

    // Wait for owned local SOCKS5 listener to pass readiness.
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

    let report = match endpoint {
        Some(addr) => {
            let local_socks = Profile {
                id: profile.id.clone(),
                revision: profile.revision,
                has_credential: false,
                spec: ProfileSpec {
                    label: profile.spec.label.clone(),
                    engine: EngineId::Native,
                    protocol: Protocol::Socks5,
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    security: Security::None,
                    transport: Transport::Tcp,
                },
            };
            match probe_native(&local_socks, None, &destination, PROBE_BUDGET, true).await {
                Ok(r) => ProfileProbeReport {
                    profile_id: profile.id.as_str().to_owned(),
                    revision: profile.revision,
                    engine: profile.spec.engine.as_str().to_owned(),
                    protocol: protocol_name(profile.spec.protocol),
                    destination: r.destination,
                    success: r.response_success,
                    status: Some(r.status),
                    latency_ms: started.elapsed().as_millis() as u64,
                    checked_at_ms: r.checked_at_ms,
                    route_verified: r.route_verified,
                    error_code: if r.response_success {
                        None
                    } else {
                        Some("PROBE_HTTP_FAILED".to_owned())
                    },
                },
                Err(err) => failure_report(
                    &profile,
                    &destination,
                    started.elapsed().as_millis() as u64,
                    err.code(),
                ),
            }
        }
        None => failure_report(
            &profile,
            &destination,
            started.elapsed().as_millis() as u64,
            if profile.spec.engine == EngineId::OpenSsh {
                "SSH_CONNECT_FAILED"
            } else {
                "ENGINE_START_FAILED"
            },
        ),
    };

    // Always tear down ephemeral instance cleanly.
    {
        let mut supervisor = control.supervisor.lock().await;
        let _ = supervisor.stop(&id);
        let cleanup_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < cleanup_deadline {
            supervisor.tick().await;
            if !supervisor.snapshots().iter().any(|s| s.id == id) {
                break;
            }
            drop(supervisor);
            tokio::time::sleep(Duration::from_millis(25)).await;
            supervisor = control.supervisor.lock().await;
        }
    }
    Ok(report)
}
