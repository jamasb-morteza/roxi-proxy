use crate::dto::{DaemonEvent, DaemonPhase};
use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};

#[derive(Clone)]
pub struct EventBus {
    inner: Arc<Inner>,
}

struct Inner {
    state: Mutex<DaemonEvent>,
    sender: broadcast::Sender<DaemonEvent>,
    slots: Arc<Semaphore>,
}

pub(crate) struct EventSubscription {
    pub snapshot: DaemonEvent,
    pub receiver: broadcast::Receiver<DaemonEvent>,
    pub(crate) _permit: OwnedSemaphorePermit,
}

impl EventBus {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(DaemonEvent {
                    schema_version: 1,
                    sequence: 0,
                    phase: DaemonPhase::Ready,
                    active_sessions: 0,
                }),
                sender: broadcast::channel(64).0,
                slots: Arc::new(Semaphore::new(8)),
            }),
        }
    }

    pub fn publish(&self, phase: DaemonPhase, active_sessions: usize) {
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.phase == phase && state.active_sessions == active_sessions {
            return;
        }
        state.sequence = state.sequence.saturating_add(1);
        state.phase = phase;
        state.active_sessions = active_sessions;
        let _ = self.inner.sender.send(state.clone());
    }

    pub(crate) fn subscribe(&self) -> Option<EventSubscription> {
        let permit = self.inner.slots.clone().try_acquire_owned().ok()?;
        // Taking the receiver and snapshot under the same lock closes the snapshot/event race.
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        Some(EventSubscription {
            snapshot: state.clone(),
            receiver: self.inner.sender.subscribe(),
            _permit: permit,
        })
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_subscribers_and_release() {
        let bus = EventBus::new();
        let mut held: Vec<_> = (0..8).map(|_| bus.subscribe().unwrap()).collect();
        assert!(bus.subscribe().is_none());
        drop(held.pop());
        assert!(bus.subscribe().is_some());
    }

    #[tokio::test]
    async fn snapshot_order_and_lag() {
        let bus = EventBus::new();
        bus.publish(DaemonPhase::Ready, 1);
        let mut sub = bus.subscribe().unwrap();
        assert_eq!(sub.snapshot.sequence, 1);
        bus.publish(DaemonPhase::Ready, 2);
        assert_eq!(sub.receiver.recv().await.unwrap().sequence, 2);
        for n in 3..100 {
            bus.publish(DaemonPhase::Ready, n);
        }
        assert!(matches!(
            sub.receiver.recv().await,
            Err(broadcast::error::RecvError::Lagged(_))
        ));
        let fresh = bus.subscribe().unwrap();
        assert_eq!(fresh.snapshot.active_sessions, 99);
        assert_eq!(fresh.snapshot.sequence, 99);
    }
}
