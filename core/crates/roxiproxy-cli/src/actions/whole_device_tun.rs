//! Pure-Rust CLI actions for opt-in whole-device TUN (`Entire device`) routing.
//!
//! Starts (or reuses) a daemon-owned local loopback mixed endpoint for the exact
//! `(profile_id, revision)`, resolves upstream bypass IP(s) to prevent routing loops,
//! and sends only non-secret control fields over IPC v2 to `roxiproxy-network-helper`.
use crate::dto::{ErrorResponse, WholeDeviceTunStatusReport};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{contracts::ProfileRepository, models::ProfileId, repositories::SqliteProfiles},
};
use roxiproxy_ipc::{
    adapters::{
        network_helper_start_tun_v2_for_peer, network_helper_stop_tun_v2_for_peer,
        network_helper_tun_status_v2_for_peer, stop_instance,
    },
    dto::{
        MAX_TUN_BYPASS_IPS, NetworkHelperRefusalCode, NetworkHelperReplyV2, TunRouteModeV2,
        WholeDeviceTunStatusV2Dto, is_valid_bypass_ip, valid_instance_id,
    },
};
use std::{collections::BTreeSet, net::IpAddr, path::Path, time::Duration};

const HELPER_UID: u32 = 0;
const STATUS_DEADLINE: Duration = Duration::from_secs(2);
const START_DEADLINE: Duration = Duration::from_secs(12);
const STOP_DEADLINE: Duration = Duration::from_secs(10);

fn err(code: &'static str, message: impl Into<String>) -> ErrorResponse {
    ErrorResponse {
        code,
        message: message.into(),
    }
}

fn route_mode_str(mode: TunRouteModeV2) -> String {
    match mode {
        TunRouteModeV2::Global => "global".to_owned(),
    }
}

fn map_status(dto: WholeDeviceTunStatusV2Dto, available: bool) -> WholeDeviceTunStatusReport {
    WholeDeviceTunStatusReport {
        known: true,
        available,
        active: dto.active,
        interface_up: dto.interface_up,
        interface_name: dto.interface_name,
        profile_id: dto.profile_id,
        profile_revision: dto.profile_revision,
        loopback_port: dto.loopback_port,
        route_mode: route_mode_str(dto.route_mode),
        udp_mode: dto.udp_mode,
        bypass_count: dto.bypass_count,
        kill_switch_armed: dto.kill_switch_armed,
        detail: dto.detail,
    }
}

fn refusal_code(code: NetworkHelperRefusalCode) -> &'static str {
    match code {
        NetworkHelperRefusalCode::VersionMismatch => "HELPER_VERSION_MISMATCH",
        NetworkHelperRefusalCode::InvalidRequest => "TUN_INVALID_REQUEST",
        NetworkHelperRefusalCode::MutationDisabled => "TUN_MUTATION_DISABLED",
        NetworkHelperRefusalCode::ConsentRequired => "CONSENT_REQUIRED",
        NetworkHelperRefusalCode::IncarnationRejected => "HELPER_HANDOFF_REQUIRED",
        NetworkHelperRefusalCode::ExecutableRejected => "TUN_ENGINE_REJECTED",
        NetworkHelperRefusalCode::RevisionStale => "PROFILE_REVISION_STALE",
        NetworkHelperRefusalCode::ScopeOccupied => "TUN_ALREADY_ACTIVE",
        NetworkHelperRefusalCode::AnchorInvalid => "TUN_START_FAILED",
        NetworkHelperRefusalCode::ForeignObjectConflict => "TUN_INTERFACE_CONFLICT",
    }
}

pub fn parse_route_mode(raw: &str) -> Result<TunRouteModeV2, ErrorResponse> {
    match raw {
        "global" => Ok(TunRouteModeV2::Global),
        _ => Err(err(
            "TUN_INVALID_ROUTE_MODE",
            "Only route mode 'global' is currently supported",
        )),
    }
}

async fn resolve_bypass_ips(host: &str, port: u16) -> Result<Vec<IpAddr>, ErrorResponse> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_valid_bypass_ip(ip) {
            return Err(err(
                "TUN_INVALID_UPSTREAM_IP",
                "Upstream profile address cannot be bypassed safely",
            ));
        }
        return Ok(vec![ip]);
    }
    let resolved = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| {
        err(
            "TUN_DNS_TIMEOUT",
            "Timed out resolving upstream server host",
        )
    })?
    .map_err(|_| err("TUN_DNS_FAILED", "Could not resolve upstream server host"))?;
    let mut set = BTreeSet::new();
    for addr in resolved {
        let ip = addr.ip();
        if is_valid_bypass_ip(ip) {
            set.insert(ip);
            if set.len() >= MAX_TUN_BYPASS_IPS {
                break;
            }
        }
    }
    if set.is_empty() {
        return Err(err(
            "TUN_NO_BYPASS_IPS",
            "Upstream hostname did not resolve to any routable IP address",
        ));
    }
    Ok(set.into_iter().collect())
}

pub async fn status() -> WholeDeviceTunStatusReport {
    let helper = match super::helper_status().await {
        Ok(report) => report,
        Err(e) => return WholeDeviceTunStatusReport::unavailable(e.message),
    };
    if !helper.reachable || helper.ipc_version != Some(2) {
        return WholeDeviceTunStatusReport::unavailable(helper.message);
    }
    let socket = Path::new(super::helper_status::HELPER_SOCKET);
    match network_helper_tun_status_v2_for_peer(socket, HELPER_UID, None, STATUS_DEADLINE).await {
        Ok(NetworkHelperReplyV2::WholeDeviceTunStatus(dto)) => {
            map_status(dto, helper.mutation_supported)
        }
        Ok(NetworkHelperReplyV2::Refused { detail, .. }) => {
            WholeDeviceTunStatusReport::unavailable(detail)
        }
        _ => WholeDeviceTunStatusReport::unavailable("Could not query whole-device TUN status."),
    }
}

pub async fn enable(
    paths: &AppPaths,
    profile_id: &str,
    revision: u64,
    route_mode_raw: &str,
    consent: bool,
) -> Result<WholeDeviceTunStatusReport, ErrorResponse> {
    if !consent {
        return Err(err(
            "CONSENT_REQUIRED",
            "Explicit consent is required to enable whole-device TUN",
        ));
    }
    if !valid_instance_id(profile_id) || revision == 0 {
        return Err(err("INVALID_PROFILE", "Invalid profile id or revision"));
    }
    let route_mode = parse_route_mode(route_mode_raw)?;

    let data_dir = paths.data_dir().to_path_buf();
    let id_owned = profile_id.to_owned();
    let (host, port) = tokio::task::spawn_blocking(move || {
        let parsed = ProfileId::parse(&id_owned)
            .map_err(|_| err("INVALID_PROFILE", "Invalid profile id"))?;
        let repo = SqliteProfiles::open_existing(&data_dir).map_err(|_| {
            err(
                "PROFILE_STORE_UNAVAILABLE",
                "Could not open Core profile store",
            )
        })?;
        let profile = repo
            .get(&parsed)
            .map_err(|_| err("PROFILE_NOT_FOUND", "Saved profile not found"))?;
        if profile.revision != revision {
            return Err(err(
                "PROFILE_REVISION_STALE",
                "Saved profile revision changed; refresh and try again",
            ));
        }
        Ok::<_, ErrorResponse>((profile.spec.host, profile.spec.port))
    })
    .await
    .map_err(|_| err("PROFILE_STORE_UNAVAILABLE", "Profile store task failed"))??;

    let bypass_ips = resolve_bypass_ips(&host, port).await?;
    let endpoint = super::profile_endpoint::start(paths, profile_id, revision, true).await?;

    let socket = Path::new(super::helper_status::HELPER_SOCKET);
    let reply = network_helper_start_tun_v2_for_peer(
        socket,
        HELPER_UID,
        None,
        endpoint.profile_id.clone(),
        endpoint.revision,
        endpoint.port,
        bypass_ips,
        route_mode,
        true,
        START_DEADLINE,
    )
    .await;

    match reply {
        Ok(NetworkHelperReplyV2::WholeDeviceTunStatus(dto)) => Ok(map_status(dto, true)),
        Ok(NetworkHelperReplyV2::Refused { code, detail }) => {
            if !endpoint.reused
                && let Ok((sock, deadline)) = super::instances::endpoint(paths)
            {
                let _ = stop_instance(&sock, deadline, &endpoint.instance_id).await;
            }
            Err(err(refusal_code(code), detail))
        }
        Err(_) | Ok(_) => {
            if !endpoint.reused
                && let Ok((sock, deadline)) = super::instances::endpoint(paths)
            {
                let _ = stop_instance(&sock, deadline, &endpoint.instance_id).await;
            }
            Err(err(
                "TUN_IPC_ERROR",
                "Could not start whole-device TUN via privileged network helper",
            ))
        }
    }
}

pub async fn disable(consent: bool) -> Result<WholeDeviceTunStatusReport, ErrorResponse> {
    if !consent {
        return Err(err(
            "CONSENT_REQUIRED",
            "Explicit consent is required to disable whole-device TUN",
        ));
    }
    let socket = Path::new(super::helper_status::HELPER_SOCKET);
    match network_helper_stop_tun_v2_for_peer(socket, HELPER_UID, None, true, STOP_DEADLINE).await {
        Ok(NetworkHelperReplyV2::WholeDeviceTunStatus(dto)) => Ok(map_status(dto, true)),
        Ok(NetworkHelperReplyV2::Refused { code, detail }) => Err(err(refusal_code(code), detail)),
        _ => Err(err(
            "TUN_IPC_ERROR",
            "Could not stop whole-device TUN via privileged network helper",
        )),
    }
}
