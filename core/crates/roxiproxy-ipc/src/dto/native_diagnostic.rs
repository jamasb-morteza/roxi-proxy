use super::{ConnectionIdentity, valid_instance_id};
use roxiproxy_core::providers::models::{Destination, Protocol};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticTarget {
    pub host: String,
    pub port: u16,
}
impl DiagnosticTarget {
    pub fn valid(&self) -> bool {
        Destination::new(&self.host, self.port).is_ok()
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartNativeDiagnostic {
    pub instance_id: String,
    pub profile_id: String,
    pub revision: u64,
    pub target: DiagnosticTarget,
}
impl StartNativeDiagnostic {
    pub fn valid(&self) -> bool {
        valid_instance_id(&self.instance_id)
            && valid_instance_id(&self.profile_id)
            && self.revision > 0
            && self.target.valid()
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticHealth {
    Unchecked,
    Checking,
    Passed,
    Failed,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeDiagnosticInfo {
    pub identity: ConnectionIdentity,
    pub protocol: Protocol,
    pub target: Option<DiagnosticTarget>,
    pub draining: bool,
    pub listener_observed: bool,
    pub active_probes: u8,
    pub active_relays: u8,
    pub health: DiagnosticHealth,
    pub status: Option<u16>,
    pub latency_ms: Option<u64>,
    pub age_ms: Option<u64>,
    pub error_code: Option<String>,
    pub route_authorized: bool,
}
impl NativeDiagnosticInfo {
    pub fn valid(&self) -> bool {
        if !self.identity.valid()
            || !matches!(
                self.protocol,
                Protocol::Socks5 | Protocol::Http | Protocol::Https
            )
            || self.active_probes.saturating_add(self.active_relays) > 4
            || self.route_authorized
            || self.listener_observed != self.target.is_some()
            || self.target.as_ref().is_some_and(|t| !t.valid())
            || self.draining && self.listener_observed
        {
            return false;
        }
        let empty = self.status.is_none()
            && self.latency_ms.is_none()
            && self.age_ms.is_none()
            && self.error_code.is_none();
        if !self.listener_observed {
            return self.health == DiagnosticHealth::Unchecked && empty;
        }
        let passed = self.status.is_some_and(|s| (200..300).contains(&s))
            && self.latency_ms.is_some_and(|ms| ms <= 30000)
            && self.error_code.is_none();
        let failed_status = self.status.is_some_and(|s| (300..=599).contains(&s))
            && self.latency_ms.is_some_and(|ms| ms <= 30000)
            && self.error_code.as_deref() == Some("PROBE_HTTP_STATUS_FAILED");
        let failed_error = self.status.is_none()
            && self.latency_ms.is_none()
            && self.error_code.as_deref().is_some_and(|c| {
                matches!(
                    c,
                    "PROXY_CONNECT_FAILED"
                        | "PROXY_AUTH_FAILED"
                        | "PROXY_REJECTED"
                        | "PROXY_INVALID_RESPONSE"
                        | "TLS_VERIFICATION_FAILED"
                        | "ROUTE_TIMEOUT"
                        | "PROBE_INVALID_RESPONSE"
                        | "INVALID_PROFILE"
                        | "UNSUPPORTED_PROVIDER"
                        | "CREDENTIAL_UNAVAILABLE"
                )
            });
        match self.health {
            DiagnosticHealth::Unchecked | DiagnosticHealth::Checking => empty,
            DiagnosticHealth::Passed => passed && self.age_ms.is_some_and(|ms| ms < 60000),
            DiagnosticHealth::Failed => {
                (failed_status || failed_error) && self.age_ms.is_some_and(|ms| ms < 60000)
            }
            DiagnosticHealth::Expired => {
                (passed || failed_status || failed_error)
                    && self.age_ms.is_some_and(|ms| ms >= 60000)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostic_wire_observation_never_grants_route_permission() {
        let mut info = NativeDiagnosticInfo {
            identity: ConnectionIdentity {
                instance_id: "1".repeat(32),
                incarnation: "2".repeat(32),
                profile_id: "3".repeat(32),
                revision: 1,
            },
            protocol: Protocol::Https,
            target: Some(DiagnosticTarget {
                host: "fixture.test".into(),
                port: 443,
            }),
            draining: false,
            listener_observed: true,
            active_probes: 0,
            active_relays: 0,
            health: DiagnosticHealth::Passed,
            status: Some(204),
            latency_ms: Some(10),
            age_ms: Some(59999),
            error_code: None,
            route_authorized: false,
        };
        assert!(info.valid());
        info.route_authorized = true;
        assert!(!info.valid());
        info.route_authorized = false;
        info.age_ms = Some(60000);
        assert!(!info.valid());
        info.health = DiagnosticHealth::Expired;
        assert!(info.valid());
        info.health = DiagnosticHealth::Passed;
        info.age_ms = Some(1);
        info.status = Some(403);
        assert!(!info.valid());
        info.health = DiagnosticHealth::Failed;
        info.error_code = Some("PROBE_HTTP_STATUS_FAILED".into());
        assert!(info.valid());
        info.draining = true;
        assert!(!info.valid());
        info.draining = false;
        info.error_code = Some("unexpected private output".into());
        assert!(!info.valid());
    }
}
