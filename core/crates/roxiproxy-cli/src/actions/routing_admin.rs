use crate::{
    commands::RoutingAdminCommand,
    dto::{ErrorResponse, RoutingAdminResponse},
};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{
        actions::{
            clear_whole_device_policy, find_provider, initialize_routing_policy,
            inspect_routing_observability, plan_routing_policy, set_whole_device_policy,
            show_whole_device_policy,
        },
        contracts::ProfileRepository,
        dto::{ClearWholeDevicePolicyInput, SetWholeDevicePolicyInput},
        models::{DnsPolicyMode, ProfileId, ProfileSpec, Protocol, TrafficCapabilities},
        repositories::SqliteProfiles,
    },
};
use std::collections::HashMap;

fn capabilities_for_profile(spec: &ProfileSpec) -> TrafficCapabilities {
    if find_provider(spec.engine, spec.protocol).is_none() {
        return TrafficCapabilities::NONE;
    }
    match spec.protocol {
        Protocol::Http | Protocol::Https | Protocol::Socks5 | Protocol::Ssh => {
            TrafficCapabilities {
                ipv4: true,
                ipv6: true,
                tcp: true,
                udp: false,
                quic: false,
                dns: true,
            }
        }
        Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks => {
            TrafficCapabilities {
                ipv4: true,
                ipv6: true,
                tcp: true,
                udp: true,
                quic: false,
                dns: true,
            }
        }
        Protocol::Hysteria2 | Protocol::Tuic | Protocol::Wireguard => TrafficCapabilities {
            ipv4: true,
            ipv6: true,
            tcp: true,
            udp: true,
            quic: true,
            dns: true,
        },
        Protocol::Openvpn => TrafficCapabilities {
            ipv4: true,
            ipv6: true,
            tcp: true,
            udp: true,
            quic: false,
            dns: true,
        },
    }
}

fn load_profile_capabilities(
    paths: &AppPaths,
) -> Result<HashMap<ProfileId, TrafficCapabilities>, ErrorResponse> {
    let store = SqliteProfiles::open_existing(paths.data_dir())?;
    let mut caps = HashMap::new();
    let mut after = None;
    loop {
        let page = store.list(100, after.as_ref())?;
        if page.is_empty() {
            break;
        }
        for profile in &page {
            caps.insert(profile.id.clone(), capabilities_for_profile(&profile.spec));
        }
        after = page.last().map(|p| p.id.clone());
        if page.len() < 100 {
            break;
        }
    }
    Ok(caps)
}

pub fn run(
    paths: &AppPaths,
    command: RoutingAdminCommand,
) -> Result<RoutingAdminResponse, ErrorResponse> {
    match command {
        RoutingAdminCommand::Init { consent } => Ok(RoutingAdminResponse::Initialized {
            schema_version: initialize_routing_policy(paths, consent)?,
        }),
        RoutingAdminCommand::WholeDeviceShow => Ok(RoutingAdminResponse::WholeDevice(Box::new(
            show_whole_device_policy(paths)?,
        ))),
        RoutingAdminCommand::WholeDeviceSet {
            profile_id,
            profile_revision,
            expected_revision,
            lan_bypass,
            allow_ipv6,
            allow_udp,
            allow_quic,
            dns_mode,
            consent,
        } => {
            let parsed_dns = DnsPolicyMode::parse(&dns_mode)?;
            let updated = set_whole_device_policy(
                paths,
                &SetWholeDevicePolicyInput {
                    profile_id,
                    profile_revision,
                    expected_revision,
                    lan_bypass,
                    allow_ipv6,
                    allow_udp,
                    allow_quic,
                    dns_mode: parsed_dns,
                    consent,
                },
            )?;
            Ok(RoutingAdminResponse::WholeDevice(Box::new(updated)))
        }
        RoutingAdminCommand::WholeDeviceClear {
            expected_revision,
            consent,
        } => {
            let cleared = clear_whole_device_policy(
                paths,
                &ClearWholeDevicePolicyInput {
                    expected_revision,
                    consent,
                },
            )?;
            Ok(RoutingAdminResponse::WholeDevice(Box::new(cleared)))
        }
        RoutingAdminCommand::Plan { app_ids } => {
            let caps = load_profile_capabilities(paths)?;
            let plan = plan_routing_policy(paths, &app_ids, &caps)?;
            Ok(RoutingAdminResponse::Plan(Box::new(plan)))
        }
        RoutingAdminCommand::Observe { app_ids } => {
            let caps = load_profile_capabilities(paths)?;
            let snapshot = inspect_routing_observability(paths, &app_ids, &caps)?;
            Ok(RoutingAdminResponse::Observability(Box::new(snapshot)))
        }
    }
}
