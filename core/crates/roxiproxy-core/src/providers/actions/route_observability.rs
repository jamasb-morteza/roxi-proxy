#[cfg(target_os = "linux")]
use crate::paths::AppPaths;
#[cfg(target_os = "linux")]
use crate::providers::{
    actions::plan_routing_policy,
    contracts::ProfileRepository,
    errors::ProviderError,
    models::{ProfileId, RoutingPrecedenceSource, TrafficCapabilities, TrafficCapabilityVerdict},
    repositories::SqliteProfiles,
};
use crate::providers::{
    dto::{
        ExactProbeEvidenceDto, RoutingObservabilitySnapshotDto, SanitizedFailureDto,
        ScopeCountersDto, ScopeObservabilityReportDto,
    },
    models::{
        KillSwitchScopeKind, RouteFailureCode, RouteFailureDomain, ScopeObservabilityInput,
        evaluate_scope_observability, sanitize_diagnostic_message,
    },
};
#[cfg(target_os = "linux")]
use std::collections::HashMap;

pub fn classify_and_redact_route_failure(
    domain: RouteFailureDomain,
    code: RouteFailureCode,
    raw_message: &str,
) -> SanitizedFailureDto {
    let (summary, redacted) = sanitize_diagnostic_message(raw_message);
    SanitizedFailureDto {
        domain,
        code,
        summary,
        redacted,
    }
}

pub fn evaluate_observability_report(
    target: String,
    scope_kind: KillSwitchScopeKind,
    profile_id: Option<String>,
    profile_revision: Option<u64>,
    input: &ScopeObservabilityInput,
) -> ScopeObservabilityReportDto {
    let verdict = evaluate_scope_observability(input);
    let failure = verdict.failure.map(|(domain, code, raw)| {
        let redacted = input.reported_failure.as_ref().is_some_and(|(_, _, msg)| {
            let (clean, did_redact) = sanitize_diagnostic_message(msg);
            did_redact && clean == raw
        });
        SanitizedFailureDto {
            domain,
            code,
            summary: raw,
            redacted,
        }
    });
    ScopeObservabilityReportDto {
        target,
        scope_kind,
        state: verdict.state,
        configured: verdict.configured,
        active: verdict.active,
        effectively_routed: verdict.effectively_routed,
        launch_guard_only: input.launch_guard_only,
        runtime_kill_switch_enforced: input.runtime_kill_switch_enforced,
        profile_id,
        profile_revision,
        counters: input.counters.map(|c| ScopeCountersDto {
            egress_packets: c.egress_packets,
            egress_bytes: c.egress_bytes,
            dropped_packets: c.dropped_packets,
            dropped_bytes: c.dropped_bytes,
            leak_packets: c.leak_packets,
            scope_attributed: c.scope_attributed,
        }),
        probe: input.exact_probe.as_ref().map(|p| ExactProbeEvidenceDto {
            profile_id: p.profile_id.clone(),
            profile_revision: p.profile_revision,
            destination: p.destination.clone(),
            protocol: p.protocol.clone(),
            route_verified: p.route_verified,
            response_success: p.response_success,
            latency_ms: p.latency_ms,
            checked_at_ms: p.checked_at_ms,
        }),
        failure,
        silent_direct_fallback: false,
        execution_authorized: false,
        host_network_mutated: false,
    }
}

#[cfg(target_os = "linux")]
pub fn inspect_routing_observability(
    paths: &AppPaths,
    app_ids: &[String],
    provider_caps: &HashMap<ProfileId, TrafficCapabilities>,
) -> Result<RoutingObservabilitySnapshotDto, ProviderError> {
    let plan = plan_routing_policy(paths, app_ids, provider_caps)?;
    let store = SqliteProfiles::open_existing(paths.data_dir())?;

    let mut scopes = Vec::with_capacity(plan.scopes.len());
    for entry in plan.scopes {
        let scope_kind = match entry.source {
            RoutingPrecedenceSource::ApplicationGroup => KillSwitchScopeKind::ApplicationGroup,
            RoutingPrecedenceSource::WholeDevice => KillSwitchScopeKind::WholeDevice,
            _ => KillSwitchScopeKind::Application,
        };
        let revision_current = match entry.profile_id.as_deref() {
            Some(pid_raw) => ProfileId::parse(pid_raw)
                .ok()
                .and_then(|pid| store.get(&pid).ok())
                .is_some_and(|p| Some(p.revision) == entry.profile_revision),
            None => entry.source != RoutingPrecedenceSource::WholeDevice,
        };
        let all_blocked = entry.verdicts == TrafficCapabilityVerdict::all_blocked();
        let reported_failure = if revision_current && all_blocked {
            Some((
                RouteFailureDomain::Route,
                RouteFailureCode::RouteUnsupportedCapabilityBlocked,
                "all protocol families blocked by policy or provider capabilities".to_owned(),
            ))
        } else {
            None
        };
        let input = ScopeObservabilityInput {
            configured: true,
            active: false,
            revision_current,
            kill_switch_engaged: false,
            crash_recovery_required: false,
            launch_guard_only: true,
            runtime_kill_switch_enforced: false,
            exact_probe: None,
            counters: None,
            reported_failure,
        };
        scopes.push(evaluate_observability_report(
            entry.target,
            scope_kind,
            entry.profile_id,
            entry.profile_revision,
            &input,
        ));
    }

    Ok(RoutingObservabilitySnapshotDto {
        schema_version: 1,
        scopes,
        execution_authorized: false,
        host_network_mutated: false,
    })
}
