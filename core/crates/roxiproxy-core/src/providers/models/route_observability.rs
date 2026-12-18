use crate::providers::errors::ProviderError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteObservabilityState {
    Configured,
    Active,
    EffectivelyRouted,
    BlockedFailClosed,
    DegradedUnverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteFailureDomain {
    Runtime,
    Auth,
    Proxy,
    DnsTls,
    Route,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteFailureCode {
    RuntimeProcessCrashed,
    RuntimeScopeMissing,
    RuntimeEnvConflict,
    RuntimeUnavailable,
    ProxyAuthRejected,
    CredentialMissingOrCorrupt,
    DaemonAdmissionRejected,
    ProxyConnectRefused,
    ProxyProtocolInvalid,
    ProxyTunnelRejected,
    ProxyTimeout,
    DnsResolutionBlockedOrFailed,
    DnsLeakDetected,
    TlsVerificationFailed,
    TlsCertificateMismatch,
    RouteRuleMissing,
    RouteEgressMismatch,
    RouteUnsupportedCapabilityBlocked,
    RouteKillSwitchEngaged,
    RouteStaleRevision,
    RouteCrashRecoveryRequired,
    RouteCounterZeroInconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchScopeKind {
    Application,
    ApplicationGroup,
    WholeDevice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchMode {
    FailClosedAlways,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeCounters {
    pub egress_packets: u64,
    pub egress_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    pub leak_packets: u64,
    pub scope_attributed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactProbeEvidence {
    pub profile_id: String,
    pub profile_revision: u64,
    pub destination: String,
    pub protocol: String,
    pub route_verified: bool,
    pub response_success: bool,
    pub latency_ms: u64,
    pub checked_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeObservabilityInput {
    pub configured: bool,
    pub active: bool,
    pub revision_current: bool,
    pub kill_switch_engaged: bool,
    pub crash_recovery_required: bool,
    pub launch_guard_only: bool,
    pub runtime_kill_switch_enforced: bool,
    pub exact_probe: Option<ExactProbeEvidence>,
    pub counters: Option<ScopeCounters>,
    pub reported_failure: Option<(RouteFailureDomain, RouteFailureCode, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeObservabilityVerdict {
    pub state: RouteObservabilityState,
    pub configured: bool,
    pub active: bool,
    pub effectively_routed: bool,
    pub failure: Option<(RouteFailureDomain, RouteFailureCode, String)>,
    pub silent_direct_fallback: bool,
}

pub fn classify_provider_error(err: &ProviderError) -> (RouteFailureDomain, RouteFailureCode) {
    match err {
        ProviderError::ProxyAuthentication => (
            RouteFailureDomain::Auth,
            RouteFailureCode::ProxyAuthRejected,
        ),
        ProviderError::Credential => (
            RouteFailureDomain::Auth,
            RouteFailureCode::CredentialMissingOrCorrupt,
        ),
        ProviderError::ProxyConnect => (
            RouteFailureDomain::Proxy,
            RouteFailureCode::ProxyConnectRefused,
        ),
        ProviderError::ProxyRejected => (
            RouteFailureDomain::Proxy,
            RouteFailureCode::ProxyTunnelRejected,
        ),
        ProviderError::ProxyResponse | ProviderError::ProbeResponse => (
            RouteFailureDomain::Proxy,
            RouteFailureCode::ProxyProtocolInvalid,
        ),
        ProviderError::RouteTimeout => (RouteFailureDomain::Proxy, RouteFailureCode::ProxyTimeout),
        ProviderError::TlsVerification => (
            RouteFailureDomain::DnsTls,
            RouteFailureCode::TlsVerificationFailed,
        ),
        ProviderError::Conflict => (
            RouteFailureDomain::Route,
            RouteFailureCode::RouteStaleRevision,
        ),
        ProviderError::NotFound => (
            RouteFailureDomain::Route,
            RouteFailureCode::RouteRuleMissing,
        ),
        ProviderError::UnsupportedProvider | ProviderError::InvalidField(_) => (
            RouteFailureDomain::Route,
            RouteFailureCode::RouteUnsupportedCapabilityBlocked,
        ),
        ProviderError::Storage
        | ProviderError::Schema
        | ProviderError::Busy
        | ProviderError::Capacity
        | ProviderError::UnsupportedOperation
        | ProviderError::ConsentRequired => (
            RouteFailureDomain::Runtime,
            RouteFailureCode::RuntimeUnavailable,
        ),
    }
}

const SENSITIVE_KEYS: &[&str] = &[
    "proxy-authorization",
    "authorization",
    "password",
    "passwd",
    "pass",
    "token",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "uuid",
    "key",
];

fn redact_url_userinfo(input: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut redacted = false;
    let mut idx = 0usize;

    while let Some(scheme_rel) = input[idx..].find("://") {
        let after_scheme = idx + scheme_rel + 3;
        out.push_str(&input[idx..after_scheme]);
        let rest = &input[after_scheme..];
        let stop = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(rest.len());
        let authority = &rest[..stop];
        if let Some(at_rel) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_rel + 1..]);
            idx = after_scheme + stop;
            redacted = true;
        } else {
            idx = after_scheme;
        }
    }
    out.push_str(&input[idx..]);
    (out, redacted)
}

fn strip_leading_punct(s: &str) -> (&str, &str) {
    let split = s
        .find(|c: char| c.is_ascii_alphanumeric() || c == '-')
        .unwrap_or(s.len());
    (&s[..split], &s[split..])
}

fn trailing_delim(s: &str) -> (&str, &str) {
    let split = s
        .rfind(|c: char| !matches!(c, ',' | ';' | ')' | ']' | '"' | '\''))
        .map_or(0, |i| i + 1);
    (&s[..split], &s[split..])
}

fn is_sensitive_key(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    SENSITIVE_KEYS.contains(&lower.as_str())
}

fn sanitize_kv_segment(seg: &str) -> (String, bool, bool) {
    let (lead, body) = strip_leading_punct(seg);
    let lower = body.to_ascii_lowercase();
    if matches!(lower.as_str(), "bearer" | "basic") {
        return (seg.to_owned(), false, true);
    }

    for sep in ['=', ':'] {
        if let Some(pos) = body.find(sep) {
            let key_part = &body[..pos];
            if is_sensitive_key(key_part) {
                let val_raw = &body[pos + 1..];
                if val_raw.is_empty() {
                    return (format!("{lead}{key_part}{sep}"), false, true);
                }
                let (_, trail) = trailing_delim(val_raw);
                return (
                    format!("{lead}{key_part}{sep}[REDACTED]{trail}"),
                    true,
                    false,
                );
            }
        }
    }
    (seg.to_owned(), false, false)
}

pub fn sanitize_diagnostic_message(raw: &str) -> (String, bool) {
    let normalized: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let (url_cleaned, mut redacted) = redact_url_userinfo(&normalized);

    let mut out_words: Vec<String> = Vec::new();
    let mut redact_next = false;

    for raw_word in url_cleaned.split_whitespace() {
        if redact_next {
            let (_, body) = strip_leading_punct(raw_word);
            let (_, trail) = trailing_delim(body);
            let lower_body = body.trim_end_matches(trail).to_ascii_lowercase();
            if matches!(lower_body.as_str(), "bearer" | "basic") {
                out_words.push(body.trim_end_matches(trail).to_owned());
                redact_next = true;
                continue;
            }
            out_words.push(format!("[REDACTED]{trail}"));
            redacted = true;
            redact_next = false;
            continue;
        }

        if raw_word.contains('&') {
            let mut sub_parts = Vec::new();
            for amp_seg in raw_word.split('&') {
                if let Some(qpos) = amp_seg.find('?') {
                    let prefix = &amp_seg[..qpos + 1];
                    let (sanitized, did_red, _) = sanitize_kv_segment(&amp_seg[qpos + 1..]);
                    redacted |= did_red;
                    sub_parts.push(format!("{prefix}{sanitized}"));
                } else {
                    let (sanitized, did_red, _) = sanitize_kv_segment(amp_seg);
                    redacted |= did_red;
                    sub_parts.push(sanitized);
                }
            }
            out_words.push(sub_parts.join("&"));
            continue;
        }

        let (sanitized, did_red, next) = sanitize_kv_segment(raw_word);
        redacted |= did_red;
        redact_next = next;
        out_words.push(sanitized);
    }

    let mut joined = out_words.join(" ");
    if joined.len() > 256 {
        let mut end = 256;
        while !joined.is_char_boundary(end) {
            end -= 1;
        }
        joined.truncate(end);
    }
    (joined, redacted)
}

pub fn evaluate_scope_observability(input: &ScopeObservabilityInput) -> ScopeObservabilityVerdict {
    if input.crash_recovery_required {
        let detail = input
            .reported_failure
            .as_ref()
            .map(|(_, _, msg)| sanitize_diagnostic_message(msg).0)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "scope awaiting crash recovery".to_owned());
        return ScopeObservabilityVerdict {
            state: RouteObservabilityState::BlockedFailClosed,
            configured: input.configured,
            active: false,
            effectively_routed: false,
            failure: Some((
                RouteFailureDomain::Route,
                RouteFailureCode::RouteCrashRecoveryRequired,
                detail,
            )),
            silent_direct_fallback: false,
        };
    }

    if input.kill_switch_engaged {
        let detail = input
            .reported_failure
            .as_ref()
            .map(|(_, _, msg)| sanitize_diagnostic_message(msg).0)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                "runtime kill switch engaged; traffic blocked fail-closed".to_owned()
            });
        return ScopeObservabilityVerdict {
            state: RouteObservabilityState::BlockedFailClosed,
            configured: input.configured,
            active: false,
            effectively_routed: false,
            failure: Some((
                RouteFailureDomain::Route,
                RouteFailureCode::RouteKillSwitchEngaged,
                detail,
            )),
            silent_direct_fallback: false,
        };
    }

    if !input.revision_current {
        return ScopeObservabilityVerdict {
            state: RouteObservabilityState::BlockedFailClosed,
            configured: input.configured,
            active: false,
            effectively_routed: false,
            failure: Some((
                RouteFailureDomain::Route,
                RouteFailureCode::RouteStaleRevision,
                "selected profile revision is stale; blocked without direct fallback".to_owned(),
            )),
            silent_direct_fallback: false,
        };
    }

    if let Some(counters) = input.counters
        && counters.leak_packets > 0
    {
        let (domain, code) = match input.reported_failure {
            Some((RouteFailureDomain::DnsTls, RouteFailureCode::DnsLeakDetected, _)) => (
                RouteFailureDomain::DnsTls,
                RouteFailureCode::DnsLeakDetected,
            ),
            _ => (
                RouteFailureDomain::Route,
                RouteFailureCode::RouteEgressMismatch,
            ),
        };
        return ScopeObservabilityVerdict {
            state: RouteObservabilityState::BlockedFailClosed,
            configured: input.configured,
            active: false,
            effectively_routed: false,
            failure: Some((
                domain,
                code,
                format!(
                    "unexpected non-selected egress or leak observed ({} packets)",
                    counters.leak_packets
                ),
            )),
            silent_direct_fallback: false,
        };
    }

    if let Some((domain, code, ref raw)) = input.reported_failure {
        let state = if !input.active && code == RouteFailureCode::RouteUnsupportedCapabilityBlocked
        {
            RouteObservabilityState::BlockedFailClosed
        } else {
            RouteObservabilityState::DegradedUnverified
        };
        return ScopeObservabilityVerdict {
            state,
            configured: input.configured,
            active: input.active && state != RouteObservabilityState::BlockedFailClosed,
            effectively_routed: false,
            failure: Some((domain, code, sanitize_diagnostic_message(raw).0)),
            silent_direct_fallback: false,
        };
    }

    if !input.configured {
        return ScopeObservabilityVerdict {
            state: RouteObservabilityState::DegradedUnverified,
            configured: false,
            active: false,
            effectively_routed: false,
            failure: Some((
                RouteFailureDomain::Route,
                RouteFailureCode::RouteRuleMissing,
                "scope routing policy is not configured".to_owned(),
            )),
            silent_direct_fallback: false,
        };
    }

    if !input.active {
        return ScopeObservabilityVerdict {
            state: RouteObservabilityState::Configured,
            configured: true,
            active: false,
            effectively_routed: false,
            failure: None,
            silent_direct_fallback: false,
        };
    }

    let Some(ref probe) = input.exact_probe else {
        return ScopeObservabilityVerdict {
            state: RouteObservabilityState::Active,
            configured: true,
            active: true,
            effectively_routed: false,
            failure: None,
            silent_direct_fallback: false,
        };
    };

    if !probe.route_verified || !probe.response_success {
        return ScopeObservabilityVerdict {
            state: RouteObservabilityState::DegradedUnverified,
            configured: true,
            active: true,
            effectively_routed: false,
            failure: Some((
                RouteFailureDomain::Proxy,
                RouteFailureCode::ProxyTunnelRejected,
                "exact-route probe did not verify selected egress".to_owned(),
            )),
            silent_direct_fallback: false,
        };
    }

    match input.counters {
        Some(counters)
            if counters.scope_attributed
                && counters.egress_packets > 0
                && counters.leak_packets == 0 =>
        {
            ScopeObservabilityVerdict {
                state: RouteObservabilityState::EffectivelyRouted,
                configured: true,
                active: true,
                effectively_routed: true,
                failure: None,
                silent_direct_fallback: false,
            }
        }
        _ => ScopeObservabilityVerdict {
            state: RouteObservabilityState::DegradedUnverified,
            configured: true,
            active: true,
            effectively_routed: false,
            failure: Some((
                RouteFailureDomain::Route,
                RouteFailureCode::RouteCounterZeroInconclusive,
                "per-scope egress counter did not observe attributed traffic".to_owned(),
            )),
            silent_direct_fallback: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_error_taxonomy_covers_five_independent_domains() {
        assert_eq!(
            classify_provider_error(&ProviderError::ProxyAuthentication),
            (
                RouteFailureDomain::Auth,
                RouteFailureCode::ProxyAuthRejected
            )
        );
        assert_eq!(
            classify_provider_error(&ProviderError::Credential),
            (
                RouteFailureDomain::Auth,
                RouteFailureCode::CredentialMissingOrCorrupt
            )
        );
        assert_eq!(
            classify_provider_error(&ProviderError::ProxyConnect),
            (
                RouteFailureDomain::Proxy,
                RouteFailureCode::ProxyConnectRefused
            )
        );
        assert_eq!(
            classify_provider_error(&ProviderError::TlsVerification),
            (
                RouteFailureDomain::DnsTls,
                RouteFailureCode::TlsVerificationFailed
            )
        );
        assert_eq!(
            classify_provider_error(&ProviderError::Conflict),
            (
                RouteFailureDomain::Route,
                RouteFailureCode::RouteStaleRevision
            )
        );
        assert_eq!(
            classify_provider_error(&ProviderError::Storage),
            (
                RouteFailureDomain::Runtime,
                RouteFailureCode::RuntimeUnavailable
            )
        );
    }

    #[test]
    fn sanitizer_redacts_urls_headers_and_tokens() {
        let (clean_url, r1) = sanitize_diagnostic_message(
            "dial failed on socks5://alice:s3cr3t_pw@10.0.0.2:1080/relay?token=tok123&uuid=deadbeef\nnext",
        );
        assert!(r1);
        assert!(!clean_url.contains("s3cr3t_pw"));
        assert!(!clean_url.contains("tok123"));
        assert!(!clean_url.contains("deadbeef"));
        assert!(!clean_url.contains('\n'));
        assert!(clean_url.contains("socks5://[REDACTED]@10.0.0.2:1080/relay"));

        let (clean_hdr, r2) = sanitize_diagnostic_message(
            "407 response: Proxy-Authorization: Basic dXNlcjpwYXNz; password=hunter2",
        );
        assert!(r2);
        assert!(!clean_hdr.contains("dXNlcjpwYXNz"));
        assert!(!clean_hdr.contains("hunter2"));
        assert!(clean_hdr.contains("Proxy-Authorization: Basic [REDACTED];"));
    }

    #[test]
    fn observability_distinguishes_configured_active_and_effectively_routed() {
        let probe = ExactProbeEvidence {
            profile_id: "0123456789abcdef0123456789abcdef".to_owned(),
            profile_revision: 2,
            destination: "203.0.113.10:443".to_owned(),
            protocol: "tcp".to_owned(),
            route_verified: true,
            response_success: true,
            latency_ms: 14,
            checked_at_ms: 1_700_000_000_000,
        };

        let configured = evaluate_scope_observability(&ScopeObservabilityInput {
            configured: true,
            active: false,
            revision_current: true,
            kill_switch_engaged: false,
            crash_recovery_required: false,
            launch_guard_only: true,
            runtime_kill_switch_enforced: false,
            exact_probe: None,
            counters: None,
            reported_failure: None,
        });
        assert_eq!(configured.state, RouteObservabilityState::Configured);
        assert!(!configured.active);
        assert!(!configured.effectively_routed);
        assert!(!configured.silent_direct_fallback);

        let active = evaluate_scope_observability(&ScopeObservabilityInput {
            configured: true,
            active: true,
            revision_current: true,
            kill_switch_engaged: false,
            crash_recovery_required: false,
            launch_guard_only: false,
            runtime_kill_switch_enforced: true,
            exact_probe: None,
            counters: None,
            reported_failure: None,
        });
        assert_eq!(active.state, RouteObservabilityState::Active);
        assert!(!active.effectively_routed);

        // Whole-interface counter (not scope_attributed) cannot certify EffectivelyRouted.
        let unattributed = evaluate_scope_observability(&ScopeObservabilityInput {
            configured: true,
            active: true,
            revision_current: true,
            kill_switch_engaged: false,
            crash_recovery_required: false,
            launch_guard_only: false,
            runtime_kill_switch_enforced: true,
            exact_probe: Some(probe.clone()),
            counters: Some(ScopeCounters {
                egress_packets: 120,
                egress_bytes: 9000,
                dropped_packets: 0,
                dropped_bytes: 0,
                leak_packets: 0,
                scope_attributed: false,
            }),
            reported_failure: None,
        });
        assert_eq!(
            unattributed.state,
            RouteObservabilityState::DegradedUnverified
        );
        assert!(!unattributed.effectively_routed);
        assert_eq!(
            unattributed.failure.as_ref().map(|f| f.1),
            Some(RouteFailureCode::RouteCounterZeroInconclusive)
        );

        let routed = evaluate_scope_observability(&ScopeObservabilityInput {
            configured: true,
            active: true,
            revision_current: true,
            kill_switch_engaged: false,
            crash_recovery_required: false,
            launch_guard_only: false,
            runtime_kill_switch_enforced: true,
            exact_probe: Some(probe),
            counters: Some(ScopeCounters {
                egress_packets: 12,
                egress_bytes: 960,
                dropped_packets: 0,
                dropped_bytes: 0,
                leak_packets: 0,
                scope_attributed: true,
            }),
            reported_failure: None,
        });
        assert_eq!(routed.state, RouteObservabilityState::EffectivelyRouted);
        assert!(routed.effectively_routed);
        assert!(routed.failure.is_none());
    }
}
