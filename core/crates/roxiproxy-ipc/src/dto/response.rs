use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Ping,
    Events,
    Cancel,
    Instances,
    ProfileInventory,
    ConnectionLifecycle,
    NativeDiagnostics,
    NativeMonitoring,
    ProfileProbe,
    ProfileEndpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RemoteErrorCode {
    InvalidRequest,
    IncompatibleVersion,
    HandshakeRequired,
    SubscriptionLimit,
    EventGap,
    LeaseExpired,
    InstanceNotFound,
    InstanceStopFailed,
    ProfileStoreUnavailable,
    ConnectionIdentityMismatch,
    ConsentRequired,
    DiagnosticBusy,
    DiagnosticNotReady,
    DiagnosticStartFailed,
    DiagnosticCapacity,
    DiagnosticDuplicate,
    DiagnosticProfileUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub id: u64,
    pub body: Reply,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Hello {
        version: u16,
        product: String,
        core_version: String,
        capabilities: Vec<Capability>,
    },
    Pong,
    MonitorStatus {
        status: super::MonitorStatus,
    },
    MonitorSet {
        identity: super::ConnectionIdentity,
        interval_seconds: Option<u32>,
    },
    GroupProbe {
        report: super::GroupProbeReport,
    },
    NativeDiagnostics {
        sessions: Vec<super::NativeDiagnosticInfo>,
    },
    NativeDiagnosticStarted {
        session: super::NativeDiagnosticInfo,
    },
    NativeDiagnosticProbeAccepted {
        identity: super::ConnectionIdentity,
    },
    NativeDiagnosticStopAccepted {
        identity: super::ConnectionIdentity,
    },
    Connections {
        connections: Vec<super::ConnectionInfo>,
    },
    ConnectionStopAccepted {
        identity: super::ConnectionIdentity,
    },
    Profiles {
        page: super::ProfilePage,
    },
    ProfileProbe {
        report: super::ProfileProbeReport,
    },
    ProfileEndpoint {
        endpoint: super::ProfileEndpointInfo,
    },
    Instances {
        instances: Vec<super::InstanceInfo>,
    },
    InstanceStopAccepted {
        instance_id: String,
    },
    Subscribed {
        snapshot: super::DaemonEvent,
    },
    Event {
        event: super::DaemonEvent,
    },
    Cancelled {
        target_id: u64,
    },
    Error {
        code: RemoteErrorCode,
    },
}
