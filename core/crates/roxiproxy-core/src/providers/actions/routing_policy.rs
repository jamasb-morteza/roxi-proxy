use crate::{
    paths::AppPaths,
    providers::{
        contracts::ProfileRepository,
        dto::{
            ClearWholeDevicePolicyInput, RoutingCoexistencePlanDto, ScopeRoutingPlanEntry,
            SetWholeDevicePolicyInput, WholeDevicePolicyDto,
        },
        errors::ProviderError,
        models::{
            ApplicationId, ApplicationMode, CoexistenceConflictKind, DnsPolicyMode, Profile,
            ProfileId, RoutingPrecedenceSource, TrafficCapabilities, TrafficCapabilityVerdict,
            TrafficDisposition, WholeDevicePolicy, WholeDevicePolicyTarget,
            evaluate_traffic_capabilities,
        },
        repositories::SqliteProfiles,
    },
};
use std::collections::HashMap;

fn whole_device_dto(
    initialized: bool,
    policy: &WholeDevicePolicy,
    profile: Option<&Profile>,
) -> WholeDevicePolicyDto {
    WholeDevicePolicyDto {
        schema_initialized: initialized,
        revision: policy.revision,
        enabled: policy.enabled,
        profile_id: policy.profile_id.as_ref().map(|p| p.as_str().to_owned()),
        profile_revision: policy.profile_revision,
        profile_label: profile.map(|p| p.spec.label.clone()),
        profile_engine: profile.map(|p| p.spec.engine.as_str().to_owned()),
        profile_protocol: profile.map(|p| format!("{:?}", p.spec.protocol).to_ascii_lowercase()),
        lan_bypass: policy.lan_bypass,
        allow_ipv6: policy.allow_ipv6,
        allow_udp: policy.allow_udp,
        allow_quic: policy.allow_quic,
        dns_mode: policy.dns_mode,
        requires_app_detection: false,
        execution_authorized: false,
        host_network_mutated: false,
    }
}

pub fn initialize_routing_policy(paths: &AppPaths, consent: bool) -> Result<u32, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    SqliteProfiles::open_existing_writable(paths.data_dir())?.initialize_routing_policy()
}

/// Read-only inspection of whole-device routing policy; never touches desktop discovery.
pub fn show_whole_device_policy(paths: &AppPaths) -> Result<WholeDevicePolicyDto, ProviderError> {
    let store = SqliteProfiles::open_existing(paths.data_dir())?;
    let (initialized, policy, profile) = store.get_whole_device_policy()?;
    Ok(whole_device_dto(initialized, &policy, profile.as_ref()))
}

pub fn set_whole_device_policy(
    paths: &AppPaths,
    input: &SetWholeDevicePolicyInput,
) -> Result<WholeDevicePolicyDto, ProviderError> {
    if !input.consent {
        return Err(ProviderError::ConsentRequired);
    }
    let pid = ProfileId::parse(&input.profile_id)?;
    let mut store = SqliteProfiles::open_existing_writable(paths.data_dir())?;
    let (policy, profile) = store.set_whole_device_policy(
        input.expected_revision,
        &WholeDevicePolicyTarget {
            profile_id: &pid,
            profile_revision: input.profile_revision,
            lan_bypass: input.lan_bypass,
            allow_ipv6: input.allow_ipv6,
            allow_udp: input.allow_udp,
            allow_quic: input.allow_quic,
            dns_mode: input.dns_mode,
        },
    )?;
    Ok(whole_device_dto(true, &policy, Some(&profile)))
}

pub fn clear_whole_device_policy(
    paths: &AppPaths,
    input: &ClearWholeDevicePolicyInput,
) -> Result<WholeDevicePolicyDto, ProviderError> {
    if !input.consent {
        return Err(ProviderError::ConsentRequired);
    }
    let mut store = SqliteProfiles::open_existing_writable(paths.data_dir())?;
    let policy = store.clear_whole_device_policy(input.expected_revision)?;
    Ok(whole_device_dto(true, &policy, None))
}

fn push_unique(conflicts: &mut Vec<CoexistenceConflictKind>, c: CoexistenceConflictKind) {
    if !conflicts.contains(&c) {
        conflicts.push(c);
    }
}

fn provider_verdict_or_fail_closed(
    store: &SqliteProfiles,
    profile_id: &ProfileId,
    expected_revision: Option<u64>,
    requested: TrafficCapabilities,
    dns_mode: DnsPolicyMode,
    provider_caps: &HashMap<ProfileId, TrafficCapabilities>,
    conflicts: &mut Vec<CoexistenceConflictKind>,
) -> TrafficCapabilityVerdict {
    match store.get(profile_id) {
        Ok(profile) if Some(profile.revision) == expected_revision => {
            let caps = provider_caps
                .get(profile_id)
                .copied()
                .unwrap_or(TrafficCapabilities::NONE);
            evaluate_traffic_capabilities(requested, caps, dns_mode)
        }
        Ok(_) | Err(ProviderError::NotFound) => {
            push_unique(conflicts, CoexistenceConflictKind::StaleRevision);
            TrafficCapabilityVerdict::all_blocked()
        }
        Err(_) => TrafficCapabilityVerdict::all_blocked(),
    }
}

/// Resolve whole-device and per-scope precedence (`Group > App > WholeDevice > Direct`)
/// without relying on desktop discovery or authorizing live host execution.
pub fn plan_routing_policy(
    paths: &AppPaths,
    app_ids: &[String],
    provider_caps: &HashMap<ProfileId, TrafficCapabilities>,
) -> Result<RoutingCoexistencePlanDto, ProviderError> {
    let store = SqliteProfiles::open_existing(paths.data_dir())?;
    let (initialized, wd_policy, wd_profile) = store.get_whole_device_policy()?;
    let wd_dto = whole_device_dto(initialized, &wd_policy, wd_profile.as_ref());

    let mut conflicts = Vec::new();
    let mut scopes = Vec::new();

    if wd_policy.enabled {
        let verdicts = if let Some(ref pid) = wd_policy.profile_id {
            let stale = wd_profile
                .as_ref()
                .is_none_or(|p| Some(p.revision) != wd_policy.profile_revision);
            if stale {
                push_unique(&mut conflicts, CoexistenceConflictKind::StaleRevision);
                TrafficCapabilityVerdict::all_blocked()
            } else {
                let caps = provider_caps
                    .get(pid)
                    .copied()
                    .unwrap_or(TrafficCapabilities::NONE);
                evaluate_traffic_capabilities(
                    wd_policy.requested_capabilities(),
                    caps,
                    wd_policy.dns_mode,
                )
            }
        } else {
            TrafficCapabilityVerdict::all_blocked()
        };

        scopes.push(ScopeRoutingPlanEntry {
            target: "whole_device".to_owned(),
            source: RoutingPrecedenceSource::WholeDevice,
            profile_id: wd_dto.profile_id.clone(),
            profile_revision: wd_dto.profile_revision,
            group_id: None,
            group_revision: None,
            lan_bypass: wd_policy.lan_bypass,
            loopback_bypass: true,
            verdicts,
            silent_direct_fallback: false,
        });
    }

    let apps_enabled = store.applications_enabled()?;
    for raw_app in app_ids {
        let app_id = ApplicationId::parse(raw_app)?;
        if apps_enabled {
            match store.application_effective_policy_snapshot(&app_id) {
                Ok(snapshot) => {
                    let (source, policy, group_id, group_revision) =
                        if let Some(ref gp) = snapshot.group_policy {
                            (
                                RoutingPrecedenceSource::ApplicationGroup,
                                Some(gp),
                                snapshot.group.as_ref().map(|g| g.id.as_str().to_owned()),
                                snapshot.group.as_ref().map(|g| g.revision),
                            )
                        } else if let Some(ref ap) = snapshot.application.policy {
                            (
                                RoutingPrecedenceSource::Application,
                                Some(ap),
                                snapshot.group.as_ref().map(|g| g.id.as_str().to_owned()),
                                snapshot.group.as_ref().map(|g| g.revision),
                            )
                        } else {
                            (RoutingPrecedenceSource::WholeDevice, None, None, None)
                        };

                    if let Some(pol) = policy {
                        match pol.mode {
                            ApplicationMode::Direct => {
                                scopes.push(ScopeRoutingPlanEntry {
                                    target: app_id.as_str().to_owned(),
                                    source: RoutingPrecedenceSource::Direct,
                                    profile_id: None,
                                    profile_revision: None,
                                    group_id,
                                    group_revision,
                                    lan_bypass: true,
                                    loopback_bypass: true,
                                    verdicts: TrafficCapabilityVerdict::all_direct(),
                                    silent_direct_fallback: false,
                                });
                            }
                            ApplicationMode::ApplicationProxy
                            | ApplicationMode::Automatic
                            | ApplicationMode::NetworkProxy
                            | ApplicationMode::WholeDevice => {
                                let verdicts = if let Some(ref pid) = pol.profile_id {
                                    provider_verdict_or_fail_closed(
                                        &store,
                                        pid,
                                        pol.profile_revision,
                                        TrafficCapabilities::ALL,
                                        DnsPolicyMode::ProviderOnly,
                                        provider_caps,
                                        &mut conflicts,
                                    )
                                } else {
                                    TrafficCapabilityVerdict::all_blocked()
                                };
                                scopes.push(ScopeRoutingPlanEntry {
                                    target: app_id.as_str().to_owned(),
                                    source,
                                    profile_id: pol.profile_id.as_ref().map(|p| p.as_str().into()),
                                    profile_revision: pol.profile_revision,
                                    group_id,
                                    group_revision,
                                    lan_bypass: wd_policy.lan_bypass,
                                    loopback_bypass: true,
                                    verdicts,
                                    silent_direct_fallback: false,
                                });
                            }
                        }
                        continue;
                    }
                }
                Err(ProviderError::NotFound) => {}
                Err(err) => return Err(err),
            }
        }

        // Unclassified app or app without group/individual policy inherits WholeDevice or Direct.
        if let Some(wd_entry) = scopes
            .iter()
            .find(|s| s.source == RoutingPrecedenceSource::WholeDevice)
            .cloned()
        {
            scopes.push(ScopeRoutingPlanEntry {
                target: app_id.as_str().to_owned(),
                ..wd_entry
            });
        } else {
            scopes.push(ScopeRoutingPlanEntry {
                target: app_id.as_str().to_owned(),
                source: RoutingPrecedenceSource::Direct,
                profile_id: None,
                profile_revision: None,
                group_id: None,
                group_revision: None,
                lan_bypass: true,
                loopback_bypass: true,
                verdicts: TrafficCapabilityVerdict {
                    ipv4: TrafficDisposition::DirectLocalOrBypass,
                    ipv6: TrafficDisposition::DirectLocalOrBypass,
                    tcp: TrafficDisposition::DirectLocalOrBypass,
                    udp: TrafficDisposition::DirectLocalOrBypass,
                    quic: TrafficDisposition::DirectLocalOrBypass,
                    dns: TrafficDisposition::DirectLocalOrBypass,
                },
                silent_direct_fallback: false,
            });
        }
    }

    Ok(RoutingCoexistencePlanDto {
        schema_version: 1,
        whole_device_requires_app_detection: false,
        execution_authorized: false,
        host_network_mutated: false,
        precedence_order: RoutingPrecedenceSource::CANONICAL_ORDER.to_vec(),
        whole_device: wd_dto,
        scopes,
        conflicts,
    })
}
