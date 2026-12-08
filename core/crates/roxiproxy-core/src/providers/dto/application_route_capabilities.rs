use crate::providers::models::ApplicationRuntime;
use serde::Serialize;

/// Evidence status, not a route admission or a runtime guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteCoverage {
    Unverified,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityCandidate {
    ChromiumFlags,
    ProxyEnvironment,
    NoneIdentified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationRouteCapabilities {
    pub schema_version: u32,
    pub runtime: ApplicationRuntime,
    pub application_proxy_supported: bool,
    pub candidate: CompatibilityCandidate,
    pub http_proxy: RouteCoverage,
    pub socks5_proxy: RouteCoverage,
    pub dns: RouteCoverage,
    pub ipv4: RouteCoverage,
    pub ipv6: RouteCoverage,
    pub tcp: RouteCoverage,
    pub udp: RouteCoverage,
    pub quic: RouteCoverage,
    pub child_processes: RouteCoverage,
    pub bypass_prevention: RouteCoverage,
    pub loopback_lan: RouteCoverage,
    pub fail_closed: RouteCoverage,
    pub credential_handoff: RouteCoverage,
    pub reason: &'static str,
}

impl ApplicationRouteCapabilities {
    /// Candidate hints never imply support. No app-facing adapter is enabled.
    pub fn unavailable(runtime: ApplicationRuntime) -> Self {
        let candidate = match runtime {
            ApplicationRuntime::Electron | ApplicationRuntime::Nwjs | ApplicationRuntime::Cef => {
                CompatibilityCandidate::ChromiumFlags
            }
            ApplicationRuntime::Unknown | ApplicationRuntime::Pwa => {
                CompatibilityCandidate::NoneIdentified
            }
            _ => CompatibilityCandidate::ProxyEnvironment,
        };
        Self {
            schema_version: 1,
            runtime,
            application_proxy_supported: false,
            candidate,
            http_proxy: RouteCoverage::Unverified,
            socks5_proxy: RouteCoverage::Unverified,
            dns: RouteCoverage::Unverified,
            ipv4: RouteCoverage::Unverified,
            ipv6: RouteCoverage::Unverified,
            tcp: RouteCoverage::Unverified,
            udp: RouteCoverage::Unverified,
            quic: RouteCoverage::Unverified,
            child_processes: RouteCoverage::Unverified,
            bypass_prevention: RouteCoverage::Unsupported,
            loopback_lan: RouteCoverage::Unverified,
            fail_closed: RouteCoverage::Unsupported,
            credential_handoff: RouteCoverage::Unsupported,
            reason: "APPLICATION_ROUTE_NOT_VERIFIED",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_runtime_claims_unverified_routing() {
        for runtime in [
            ApplicationRuntime::Electron,
            ApplicationRuntime::Tauri,
            ApplicationRuntime::Wails,
            ApplicationRuntime::Neutralinojs,
            ApplicationRuntime::Nwjs,
            ApplicationRuntime::Cef,
            ApplicationRuntime::WebView,
            ApplicationRuntime::Pwa,
            ApplicationRuntime::Native,
            ApplicationRuntime::Unknown,
        ] {
            let capability = ApplicationRouteCapabilities::unavailable(runtime);
            let json = serde_json::to_value(&capability).unwrap();
            assert_eq!(capability.runtime, runtime);
            assert_eq!(json["application_proxy_supported"], false);
            for field in [
                "http_proxy",
                "socks5_proxy",
                "dns",
                "ipv4",
                "ipv6",
                "tcp",
                "udp",
                "quic",
                "child_processes",
                "loopback_lan",
            ] {
                assert_eq!(json[field], "unverified");
            }
            for field in ["bypass_prevention", "fail_closed", "credential_handoff"] {
                assert_eq!(json[field], "unsupported");
            }
        }
    }

    #[test]
    fn compatibility_hint_is_not_support() {
        let caps = ApplicationRouteCapabilities::unavailable(ApplicationRuntime::Electron);
        assert_eq!(caps.candidate, CompatibilityCandidate::ChromiumFlags);
        assert!(!caps.application_proxy_supported);
        assert_eq!(
            ApplicationRouteCapabilities::unavailable(ApplicationRuntime::Unknown).candidate,
            CompatibilityCandidate::NoneIdentified
        );
    }
}
