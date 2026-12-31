use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: u64,
    pub version: u16,
    pub body: Method,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum Method {
    Hello {
        min_version: u16,
        max_version: u16,
    },
    Ping,
    MonitorStatus,
    SetMonitor {
        identity: super::ConnectionIdentity,
        interval_seconds: Option<u32>,
        consent: bool,
    },
    ProbeGroup {
        group_id: String,
        revision: u64,
        consent: bool,
    },
    ListInstances,
    ListConnections,
    ListNativeDiagnostics,
    StartNativeDiagnostic {
        request: super::StartNativeDiagnostic,
        consent: bool,
    },
    ProbeNativeDiagnostic {
        identity: super::ConnectionIdentity,
        consent: bool,
    },
    StopNativeDiagnostic {
        identity: super::ConnectionIdentity,
        consent: bool,
    },
    StopConnection {
        identity: super::ConnectionIdentity,
        consent: bool,
    },
    ListProfiles {
        limit: u16,
        after: Option<String>,
    },
    ProbeProfile {
        profile_id: String,
        revision: u64,
        consent: bool,
    },
    StartProfileEndpoint {
        profile_id: String,
        revision: u64,
        consent: bool,
    },
    StopInstance {
        instance_id: String,
    },
    Subscribe,
    Cancel {
        target_id: u64,
    },
}
