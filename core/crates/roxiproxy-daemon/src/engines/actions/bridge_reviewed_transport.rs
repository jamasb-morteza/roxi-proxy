use super::open_application_route;
use crate::engines::{
    errors::SupervisorError,
    models::{ApplicationRoute, AttestedTransportPeer},
};
use std::time::Duration;

/// Kernel peer identity expected by a trusted in-process caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedTransportPeer {
    pub uid: u32,
    pub pid: u32,
}
use tokio::{io::copy_bidirectional, net::UnixStream};

/// Internal one-shot transport handoff. The caller must own/attest the
/// connected local socket; this is not a process authorization grant.
/// The scoped native engine is the sole upstream connector. No destination
/// is accepted from the downstream stream and no direct fallback exists.
/// Dropping the future also drops the owned route and closes its listener.
pub async fn bridge_reviewed_transport(
    route: ApplicationRoute,
    downstream: UnixStream,
    expected_peer: ExpectedTransportPeer,
    consent: bool,
) -> Result<(u64, u64), SupervisorError> {
    bridge(route, downstream, expected_peer, None, consent).await
}

/// Strict owned-namespace handoff. Captured process identity and namespace
/// are revalidated before admission and while forwarding.
pub async fn bridge_owned_transport(
    route: ApplicationRoute,
    downstream: UnixStream,
    peer: AttestedTransportPeer,
    consent: bool,
) -> Result<(u64, u64), SupervisorError> {
    let expected = ExpectedTransportPeer {
        uid: peer.uid(),
        pid: peer.pid(),
    };
    bridge(route, downstream, expected, Some(peer), consent).await
}

async fn bridge(
    mut route: ApplicationRoute,
    mut downstream: UnixStream,
    expected_peer: ExpectedTransportPeer,
    attestation: Option<AttestedTransportPeer>,
    consent: bool,
) -> Result<(u64, u64), SupervisorError> {
    if !consent {
        return Err(SupervisorError::ConsentRequired);
    }
    let observed = downstream
        .peer_cred()
        .map_err(|_| SupervisorError::IdentityMismatch)?;
    if observed.uid() != expected_peer.uid
        || observed.pid().and_then(|p| u32::try_from(p).ok()) != Some(expected_peer.pid)
    {
        return Err(SupervisorError::IdentityMismatch);
    }
    if let Some(peer) = &attestation {
        peer.verify()?;
    }
    let mut upstream = open_application_route(&mut route, consent).await?;
    if let Some(peer) = &attestation {
        peer.verify()?;
    }
    let deadline = tokio::time::Instant::from_std(route.expires);
    let result = {
        let copy = copy_bidirectional(&mut downstream, &mut upstream);
        tokio::pin!(copy);
        loop {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => break Err(SupervisorError::NotReady),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    if route.current_access().is_err() || attestation.as_ref().is_some_and(|peer|peer.verify().is_err()) {
                        break Err(SupervisorError::IdentityMismatch);
                    }
                }
                result = &mut copy => {
                    break if route.current_access().is_err() || attestation.as_ref().is_some_and(|peer|peer.verify().is_err()) {
                        Err(SupervisorError::NotReady)
                    } else {
                        result.map_err(|_| SupervisorError::NativeSessionStopped)
                    };
                }
            }
        }
    };
    route.close();
    result
}
