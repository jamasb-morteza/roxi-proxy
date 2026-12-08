use ring::rand::{SecureRandom, SystemRandom};
use roxiproxy_ipc::dto::{
    ConnectionIdentity, DiagnosticHealth, HealthEvent, MonitorPolicy, MonitorStatus,
    NativeDiagnosticInfo, RemoteErrorCode,
};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

struct Policy {
    identity: ConnectionIdentity,
    interval_seconds: u32,
    next_due: Instant,
    last_admission_error: Option<RemoteErrorCode>,
}
pub(crate) struct MonitoringState {
    epoch: Option<String>,
    policies: Vec<Policy>,
    observed: Vec<(ConnectionIdentity, DiagnosticHealth)>,
    events: VecDeque<HealthEvent>,
    sequence: u64,
}
impl MonitoringState {
    pub fn new() -> Self {
        let mut bytes = [0u8; 16];
        let epoch = SystemRandom::new()
            .fill(&mut bytes)
            .ok()
            .map(|_| hex::encode(bytes));
        Self {
            epoch,
            policies: Vec::new(),
            observed: Vec::new(),
            events: VecDeque::new(),
            sequence: 0,
        }
    }
    pub fn set(&mut self, identity: &ConnectionIdentity, interval: Option<u32>, now: Instant) {
        self.policies.retain(|p| &p.identity != identity);
        if let Some(interval_seconds) = interval {
            self.policies.push(Policy {
                identity: identity.clone(),
                interval_seconds,
                next_due: now,
                last_admission_error: None,
            });
        }
    }
    fn emit(
        &mut self,
        identity: ConnectionIdentity,
        previous: Option<DiagnosticHealth>,
        current: Option<DiagnosticHealth>,
    ) {
        if previous == current {
            return;
        }
        self.sequence = self.sequence.saturating_add(1);
        if self.events.len() == 64 {
            self.events.pop_front();
        }
        self.events.push_back(HealthEvent {
            sequence: self.sequence,
            identity,
            previous,
            current,
        });
    }
    pub fn observe(&mut self, sessions: &[NativeDiagnosticInfo]) {
        self.policies.retain(|p| {
            sessions
                .iter()
                .any(|s| s.identity == p.identity && s.listener_observed && !s.draining)
        });
        let current: Vec<_> = sessions
            .iter()
            .map(|s| (s.identity.clone(), s.health))
            .collect();
        let old = std::mem::take(&mut self.observed);
        for (id, phase) in &old {
            if !current.iter().any(|(i, _)| i == id) {
                self.emit(id.clone(), Some(*phase), None)
            }
        }
        for (id, phase) in &current {
            let previous = old.iter().find(|(i, _)| i == id).map(|(_, p)| *p);
            self.emit(id.clone(), previous, Some(*phase));
        }
        self.observed = current;
    }
    pub fn take_due(&mut self, now: Instant) -> Option<ConnectionIdentity> {
        // Earliest due, one per tick; missed intervals do not accumulate.
        let p = self
            .policies
            .iter_mut()
            .filter(|p| p.next_due <= now)
            .min_by_key(|p| p.next_due)?;
        p.next_due = now + Duration::from_secs(u64::from(p.interval_seconds));
        Some(p.identity.clone())
    }
    pub fn admission(&mut self, id: &ConnectionIdentity, result: Result<(), RemoteErrorCode>) {
        if let Some(p) = self.policies.iter_mut().find(|p| &p.identity == id) {
            p.last_admission_error = result.err();
        }
    }
    pub fn status(
        &self,
        sessions: Vec<NativeDiagnosticInfo>,
        now: Instant,
    ) -> Result<MonitorStatus, RemoteErrorCode> {
        Ok(MonitorStatus {
            epoch: self
                .epoch
                .clone()
                .ok_or(RemoteErrorCode::DiagnosticNotReady)?,
            sessions,
            policies: self
                .policies
                .iter()
                .map(|p| MonitorPolicy {
                    identity: p.identity.clone(),
                    interval_seconds: p.interval_seconds,
                    next_due_ms: p.next_due.saturating_duration_since(now).as_millis() as u64,
                    last_admission_error: p.last_admission_error,
                })
                .collect(),
            events: self.events.iter().cloned().collect(),
            latest_sequence: self.sequence,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn identity(n: u8) -> ConnectionIdentity {
        ConnectionIdentity {
            instance_id: format!("{n:032x}"),
            incarnation: "a".repeat(32),
            profile_id: "b".repeat(32),
            revision: 1,
        }
    }
    #[test]
    fn monotonic_schedule_skips_missed_intervals_and_disables() {
        let mut s = MonitoringState::new();
        let now = Instant::now();
        let id = identity(1);
        s.set(&id, Some(30), now);
        assert_eq!(s.take_due(now), Some(id.clone()));
        assert!(s.take_due(now + Duration::from_secs(29)).is_none());
        let later = now + Duration::from_secs(100);
        assert_eq!(s.take_due(later), Some(id.clone()));
        assert!(s.take_due(later).is_none());
        s.set(&id, None, later);
        assert!(s.take_due(later + Duration::from_secs(100)).is_none());
    }
    #[test]
    fn event_ring_is_bounded_and_sequence_monotonic() {
        let mut s = MonitoringState::new();
        let id = identity(1);
        for _ in 0..40 {
            s.emit(id.clone(), None, Some(DiagnosticHealth::Unchecked));
            s.emit(id.clone(), Some(DiagnosticHealth::Unchecked), None);
        }
        let status = s.status(vec![], Instant::now()).unwrap();
        assert_eq!(status.events.len(), 64);
        assert_eq!(status.events[0].sequence, 17);
        assert_eq!(status.latest_sequence, 80);
        assert!(status.valid());
    }
}
