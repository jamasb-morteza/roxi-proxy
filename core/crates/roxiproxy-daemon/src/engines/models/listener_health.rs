use roxiproxy_core::providers::{dto::NativeProbeReport, errors::ProviderError};
use std::time::{Duration, Instant};
pub const LISTENER_HEALTH_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerHealthPhase {
    Unchecked,
    Checking,
    Passed,
    Failed,
    Expired,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerHealthSnapshot {
    pub phase: ListenerHealthPhase,
    pub status: Option<u16>,
    pub latency_ms: Option<u64>,
    pub error_code: Option<&'static str>,
    pub age_ms: Option<u64>,
}

#[derive(Default)]
pub(super) enum ListenerHealth {
    #[default]
    Unchecked,
    Checking,
    Finished {
        at: Instant,
        status: Option<u16>,
        latency_ms: Option<u64>,
        error_code: Option<&'static str>,
    },
}
impl ListenerHealth {
    pub fn finish(result: &Result<NativeProbeReport, ProviderError>, at: Instant) -> Self {
        match result {
            Ok(report) => Self::Finished {
                at,
                status: Some(report.status),
                latency_ms: Some(report.latency_ms),
                error_code: if report.route_verified && report.response_success {
                    None
                } else {
                    Some("PROBE_HTTP_STATUS_FAILED")
                },
            },
            Err(error) => Self::Finished {
                at,
                status: None,
                latency_ms: None,
                error_code: Some(error.code()),
            },
        }
    }
    pub fn snapshot(&self, now: Instant) -> ListenerHealthSnapshot {
        match self {
            Self::Unchecked | Self::Checking => ListenerHealthSnapshot {
                phase: if matches!(self, Self::Checking) {
                    ListenerHealthPhase::Checking
                } else {
                    ListenerHealthPhase::Unchecked
                },
                status: None,
                latency_ms: None,
                error_code: None,
                age_ms: None,
            },
            Self::Finished {
                at,
                status,
                latency_ms,
                error_code,
            } => {
                let age = now.saturating_duration_since(*at);
                ListenerHealthSnapshot {
                    phase: if age >= LISTENER_HEALTH_TTL {
                        ListenerHealthPhase::Expired
                    } else if error_code.is_some() {
                        ListenerHealthPhase::Failed
                    } else {
                        ListenerHealthPhase::Passed
                    },
                    status: *status,
                    latency_ms: *latency_ms,
                    error_code: *error_code,
                    age_ms: Some(age.as_millis().min(u128::from(u64::MAX)) as u64),
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use roxiproxy_core::providers::models::Protocol;
    #[test]
    fn only_successful_current_observation_passes_and_monotonic_age_expires() {
        let now = Instant::now();
        for status in [204, 403] {
            let report = NativeProbeReport {
                profile_id: "fixture".into(),
                revision: 1,
                protocol: Protocol::Socks5,
                destination: "fixture.test:443".into(),
                status,
                latency_ms: 3,
                checked_at_ms: 0,
                route_verified: true,
                response_success: status == 204,
            };
            let health = ListenerHealth::finish(&Ok(report), now);
            assert_eq!(
                health.snapshot(now).phase,
                if status == 204 {
                    ListenerHealthPhase::Passed
                } else {
                    ListenerHealthPhase::Failed
                }
            );
            assert_eq!(
                health.snapshot(now + LISTENER_HEALTH_TTL).phase,
                ListenerHealthPhase::Expired
            );
            assert_eq!(
                health.snapshot(now + LISTENER_HEALTH_TTL).status,
                Some(status)
            );
        }
        let failure =
            ListenerHealth::finish(&Err(ProviderError::TlsVerification), now).snapshot(now);
        assert_eq!(failure.phase, ListenerHealthPhase::Failed);
        assert_eq!(failure.error_code, Some("TLS_VERIFICATION_FAILED"));
        assert_eq!(failure.status, None);
    }
}
