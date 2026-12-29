use crate::{
    paths::AppPaths,
    providers::{
        contracts::ProfileRepository,
        dto::{
            AddRouteRuleInput, EvaluateRouteQueryInput, RemoveRouteRuleInput, RouteDecisionDto,
            RouteRuleConflictDto, RouteRuleDto, RouteRuleSetSnapshotDto, RouteRuleSettingsDto,
            UpdateRouteRuleSettingsInput,
        },
        errors::ProviderError,
        models::{
            ApplicationGroupId, ApplicationId, ApplicationMode, CountryRuleBundle, DnsPolicyMode,
            DnsRuleStrategy, ProfileId, RouteDecisionTier, RouteEvaluationContext, RouteQuery,
            RouteRule, RouteRuleConflict, RouteRuleSettings, ScopeDefaultDecision,
            TrafficCapabilities, TrafficCapabilityVerdict, detect_route_rule_conflicts,
            evaluate_route_decision, evaluate_traffic_capabilities, normalize_domain,
        },
        repositories::SqliteProfiles,
    },
};
use std::collections::HashMap;

fn settings_dto(initialized: bool, s: &RouteRuleSettings) -> RouteRuleSettingsDto {
    RouteRuleSettingsDto {
        schema_initialized: initialized,
        revision: s.revision,
        mode: s.mode,
        local_bypass: s.local_bypass,
        iran_bypass: s.iran_bypass,
        dns_strategy: s.dns_strategy,
        iran_bundle_sha256: s.iran_bundle_sha256.clone(),
        execution_authorized: false,
        host_network_mutated: false,
    }
}

fn rule_dto(r: &RouteRule) -> RouteRuleDto {
    RouteRuleDto {
        id: r.id.clone(),
        priority: r.priority,
        enabled: r.enabled,
        scope: r.scope.canonical_tag(),
        action: r.action,
        matcher: r.matcher.canonical_string(),
        matcher_kind: r.matcher.matcher_kind().to_owned(),
        note: r.note.clone(),
    }
}

fn conflict_dto(c: &RouteRuleConflict) -> RouteRuleConflictDto {
    RouteRuleConflictDto {
        kind: c.kind,
        severity: c.severity,
        primary_rule_id: c.primary_rule_id.clone(),
        secondary_rule_id: c.secondary_rule_id.clone(),
        summary: c.summary.clone(),
    }
}

fn snapshot_dto(
    initialized: bool,
    settings: &RouteRuleSettings,
    rules: &[RouteRule],
) -> RouteRuleSetSnapshotDto {
    let conflicts = detect_route_rule_conflicts(settings, rules);
    RouteRuleSetSnapshotDto {
        schema_version: 1,
        settings: settings_dto(initialized, settings),
        rules: rules.iter().map(rule_dto).collect(),
        conflicts: conflicts.iter().map(conflict_dto).collect(),
        canonical_tier_order: RouteDecisionTier::CANONICAL_ORDER.to_vec(),
        execution_authorized: false,
        host_network_mutated: false,
    }
}

pub fn initialize_route_rules(paths: &AppPaths, consent: bool) -> Result<u32, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    SqliteProfiles::open_existing_writable(paths.data_dir())?.initialize_route_rules()
}

pub fn inspect_route_rules(paths: &AppPaths) -> Result<RouteRuleSetSnapshotDto, ProviderError> {
    let store = SqliteProfiles::open_existing(paths.data_dir())?;
    let (initialized, settings, rules) = store.get_route_rules()?;
    Ok(snapshot_dto(initialized, &settings, &rules))
}

pub fn update_route_rule_settings(
    paths: &AppPaths,
    input: &UpdateRouteRuleSettingsInput,
) -> Result<RouteRuleSetSnapshotDto, ProviderError> {
    if !input.consent {
        return Err(ProviderError::ConsentRequired);
    }
    let next = RouteRuleSettings {
        revision: input.expected_revision,
        mode: input.mode,
        local_bypass: input.local_bypass,
        iran_bypass: input.iran_bypass,
        dns_strategy: input.dns_strategy,
        iran_bundle_sha256: input.iran_bundle_sha256.clone(),
    };
    next.validate()?;
    let mut store = SqliteProfiles::open_existing_writable(paths.data_dir())?;
    let updated = store.update_route_rule_settings(input.expected_revision, &next)?;
    let (_, _, rules) = store.get_route_rules()?;
    Ok(snapshot_dto(true, &updated, &rules))
}

pub fn add_route_rule(
    paths: &AppPaths,
    input: &AddRouteRuleInput,
) -> Result<RouteRuleSetSnapshotDto, ProviderError> {
    if !input.consent {
        return Err(ProviderError::ConsentRequired);
    }
    let rule = RouteRule {
        id: String::new(),
        priority: input.priority,
        enabled: input.enabled,
        scope: input.scope.clone(),
        matcher: input.matcher.clone(),
        action: input.action,
        note: input.note.clone(),
    };
    let mut store = SqliteProfiles::open_existing_writable(paths.data_dir())?;
    let (updated, rules) = store.add_route_rule(input.expected_revision, &rule)?;
    Ok(snapshot_dto(true, &updated, &rules))
}

pub fn add_route_rules_batch(
    paths: &AppPaths,
    expected_revision: u64,
    rules: &[RouteRule],
    consent: bool,
) -> Result<RouteRuleSetSnapshotDto, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let mut store = SqliteProfiles::open_existing_writable(paths.data_dir())?;
    let (updated, saved) = store.add_route_rules_batch(expected_revision, rules)?;
    Ok(snapshot_dto(true, &updated, &saved))
}

pub fn remove_route_rule(
    paths: &AppPaths,
    input: &RemoveRouteRuleInput,
) -> Result<RouteRuleSetSnapshotDto, ProviderError> {
    if !input.consent {
        return Err(ProviderError::ConsentRequired);
    }
    let mut store = SqliteProfiles::open_existing_writable(paths.data_dir())?;
    let (updated, saved) = store.remove_route_rule(input.expected_revision, &input.rule_id)?;
    Ok(snapshot_dto(true, &updated, &saved))
}

fn verdict_for_policy(
    store: &SqliteProfiles,
    profile_id: Option<&ProfileId>,
    expected_revision: Option<u64>,
    dns_mode: DnsPolicyMode,
    provider_caps: &HashMap<ProfileId, TrafficCapabilities>,
) -> (
    Option<ScopeDefaultDecision>,
    Option<TrafficCapabilityVerdict>,
) {
    let Some(pid) = profile_id else {
        return (
            Some(ScopeDefaultDecision::BlockedFailClosed),
            Some(TrafficCapabilityVerdict::all_blocked()),
        );
    };
    match store.get(pid) {
        Ok(profile) if Some(profile.revision) == expected_revision => {
            let caps = provider_caps
                .get(pid)
                .copied()
                .unwrap_or(TrafficCapabilities::NONE);
            let verdict = evaluate_traffic_capabilities(TrafficCapabilities::ALL, caps, dns_mode);
            (Some(ScopeDefaultDecision::SelectedProvider), Some(verdict))
        }
        Ok(_) | Err(_) => (
            Some(ScopeDefaultDecision::BlockedFailClosed),
            Some(TrafficCapabilityVerdict::all_blocked()),
        ),
    }
}

pub fn evaluate_route_query(
    paths: &AppPaths,
    input: &EvaluateRouteQueryInput,
    provider_caps: &HashMap<ProfileId, TrafficCapabilities>,
    country_bundle: Option<&CountryRuleBundle>,
) -> Result<RouteDecisionDto, ProviderError> {
    let norm_domain = input.domain.as_deref().map(normalize_domain).transpose()?;
    let parsed_app = input
        .app_id
        .as_deref()
        .map(ApplicationId::parse)
        .transpose()?;
    let parsed_group = input
        .group_id
        .as_deref()
        .map(ApplicationGroupId::parse)
        .transpose()?;

    let store = SqliteProfiles::open_existing(paths.data_dir())?;
    let (_rules_init, settings, rules) = store.get_route_rules()?;
    let (_wd_init, wd_policy, wd_profile) = store.get_whole_device_policy()?;
    let apps_enabled = store.applications_enabled()?;

    let effective_dns_mode = match settings.dns_strategy {
        DnsRuleStrategy::BlockAll => DnsPolicyMode::BlockAll,
        DnsRuleStrategy::ProviderOnly | DnsRuleStrategy::SplitByRule => DnsPolicyMode::ProviderOnly,
    };

    let mut effective_group_id = parsed_group.as_ref().map(|g| g.as_str().to_owned());
    let mut scope_default: Option<ScopeDefaultDecision> = None;
    let mut provider_verdict: Option<TrafficCapabilityVerdict> = None;

    if let Some(ref app_id) = parsed_app
        && apps_enabled
    {
        match store.application_effective_policy_snapshot(app_id) {
            Ok(snapshot) => {
                if effective_group_id.is_none() {
                    effective_group_id = snapshot.group.as_ref().map(|g| g.id.as_str().to_owned());
                }
                if let Some(pol) = snapshot
                    .group_policy
                    .as_ref()
                    .or(snapshot.application.policy.as_ref())
                {
                    match pol.mode {
                        ApplicationMode::Direct => {
                            scope_default = Some(ScopeDefaultDecision::DirectBypass);
                        }
                        ApplicationMode::ApplicationProxy
                        | ApplicationMode::Automatic
                        | ApplicationMode::NetworkProxy
                        | ApplicationMode::WholeDevice => {
                            (scope_default, provider_verdict) = verdict_for_policy(
                                &store,
                                pol.profile_id.as_ref(),
                                pol.profile_revision,
                                effective_dns_mode,
                                provider_caps,
                            );
                        }
                    }
                }
            }
            Err(ProviderError::NotFound) => {}
            Err(err) => return Err(err),
        }
    } else if let Some(ref gid) = parsed_group
        && apps_enabled
        && let Some(saved_gp) = store
            .list_application_group_policies()?
            .into_iter()
            .find(|gp| gp.group_id == *gid)
    {
        match saved_gp.policy.mode {
            ApplicationMode::Direct => {
                scope_default = Some(ScopeDefaultDecision::DirectBypass);
            }
            ApplicationMode::ApplicationProxy
            | ApplicationMode::Automatic
            | ApplicationMode::NetworkProxy
            | ApplicationMode::WholeDevice => {
                (scope_default, provider_verdict) = verdict_for_policy(
                    &store,
                    saved_gp.policy.profile_id.as_ref(),
                    saved_gp.policy.profile_revision,
                    effective_dns_mode,
                    provider_caps,
                );
            }
        }
    }

    if scope_default.is_none() && wd_policy.enabled {
        let stale = wd_profile
            .as_ref()
            .is_none_or(|p| Some(p.revision) != wd_policy.profile_revision);
        if stale {
            scope_default = Some(ScopeDefaultDecision::BlockedFailClosed);
            provider_verdict = Some(TrafficCapabilityVerdict::all_blocked());
        } else if let Some(ref pid) = wd_policy.profile_id {
            let caps = provider_caps
                .get(pid)
                .copied()
                .unwrap_or(TrafficCapabilities::NONE);
            let wd_dns = if settings.dns_strategy == DnsRuleStrategy::BlockAll {
                DnsPolicyMode::BlockAll
            } else {
                wd_policy.dns_mode
            };
            let verdict =
                evaluate_traffic_capabilities(wd_policy.requested_capabilities(), caps, wd_dns);
            provider_verdict = Some(verdict);
        } else {
            scope_default = Some(ScopeDefaultDecision::BlockedFailClosed);
            provider_verdict = Some(TrafficCapabilityVerdict::all_blocked());
        }
    }

    let query = RouteQuery {
        domain: norm_domain,
        ip: input.ip,
        port: input.port,
        is_udp: input.is_udp,
        is_dns: input.is_dns,
        app_id: parsed_app.map(|a| a.as_str().to_owned()),
        group_id: effective_group_id,
        is_engine_process: input.is_engine_process,
    };

    let decision = evaluate_route_decision(
        &query,
        &RouteEvaluationContext {
            settings: &settings,
            rules: &rules,
            country_bundle,
            scope_default,
            provider_verdict,
        },
    );

    Ok(RouteDecisionDto {
        target: decision.target,
        dns_target: decision.dns_target,
        winning_tier: decision.winning_tier,
        matched_rule_id: decision.matched_rule_id,
        reason: decision.reason,
        silent_direct_fallback: false,
        execution_authorized: false,
        host_network_mutated: false,
    })
}
