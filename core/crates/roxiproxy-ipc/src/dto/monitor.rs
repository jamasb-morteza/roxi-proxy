use super::{
    ConnectionIdentity, DiagnosticHealth, NativeDiagnosticInfo, RemoteErrorCode, valid_instance_id,
};
use serde::{Deserialize, Serialize};
pub const MIN_MONITOR_INTERVAL: u32 = 30;
pub const MAX_MONITOR_INTERVAL: u32 = 3600;
pub fn valid_monitor_interval(interval: Option<u32>) -> bool {
    interval.is_none_or(|s| (MIN_MONITOR_INTERVAL..=MAX_MONITOR_INTERVAL).contains(&s))
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitorPolicy {
    pub identity: ConnectionIdentity,
    pub interval_seconds: u32,
    pub next_due_ms: u64,
    pub last_admission_error: Option<RemoteErrorCode>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthEvent {
    pub sequence: u64,
    pub identity: ConnectionIdentity,
    pub previous: Option<DiagnosticHealth>,
    pub current: Option<DiagnosticHealth>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitorStatus {
    pub epoch: String,
    pub sessions: Vec<NativeDiagnosticInfo>,
    pub policies: Vec<MonitorPolicy>,
    pub events: Vec<HealthEvent>,
    pub latest_sequence: u64,
}
impl MonitorStatus {
    pub fn valid(&self) -> bool {
        valid_instance_id(&self.epoch)
            && self.sessions.len() <= 16
            && self.policies.len() <= 16
            && self.events.len() <= 64
            && self.sessions.iter().enumerate().all(|(i, s)| {
                s.valid()
                    && self.sessions[..i]
                        .iter()
                        .all(|p| p.identity.instance_id != s.identity.instance_id)
            })
            && self.policies.iter().enumerate().all(|(i, p)| {
                p.identity.valid()
                    && valid_monitor_interval(Some(p.interval_seconds))
                    && p.next_due_ms <= u64::from(p.interval_seconds) * 1000
                    && self.sessions.iter().any(|s| s.identity == p.identity)
                    && self.policies[..i].iter().all(|q| q.identity != p.identity)
            })
            && self.events.iter().enumerate().all(|(i, e)| {
                e.identity.valid()
                    && e.sequence > 0
                    && e.previous != e.current
                    && (i == 0 || self.events[i - 1].sequence.checked_add(1) == Some(e.sequence))
            })
            && self.events.last().map_or(self.latest_sequence == 0, |e| {
                e.sequence == self.latest_sequence
            })
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupProbeRow {
    pub profile_id: String,
    pub identity: Option<ConnectionIdentity>,
    pub error: Option<RemoteErrorCode>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupProbeReport {
    pub group_id: String,
    pub revision: u64,
    pub rows: Vec<GroupProbeRow>,
}
impl GroupProbeReport {
    pub fn valid(&self) -> bool {
        valid_instance_id(&self.group_id)
            && self.revision > 0
            && self.rows.len() <= 128
            && self.rows.iter().enumerate().all(|(i, r)| {
                valid_instance_id(&r.profile_id)
                    && self.rows[..i].iter().all(|p| p.profile_id != r.profile_id)
                    && r.identity
                        .as_ref()
                        .is_none_or(|id| id.valid() && id.profile_id == r.profile_id)
                    && (r.error.is_some() || r.identity.is_some())
            })
    }
}
