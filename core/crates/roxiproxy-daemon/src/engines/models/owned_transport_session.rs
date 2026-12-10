//! Owns a trusted, already spawned fixture supervisor and one private endpoint.
//! This is not a public executable selection or route authorization API.
use super::{ApplicationRoute, AttestedTransportPeer};
use crate::engines::{actions::bridge_owned_transport, errors::SupervisorError};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{os::unix::fs::PermissionsExt, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    process::Child,
    time::timeout,
};
use zeroize::Zeroizing;

const HANDOFF_TIMEOUT: Duration = Duration::from_secs(5);

pub struct OwnedTransportSession {
    child: Child,
    provisioned_fixture: bool,
}

impl OwnedTransportSession {
    /// The child must be launched by a trusted internal owner with piped
    /// stdin/stdout. Never accept executable paths or PIDs from IPC.
    pub fn new(child: Child) -> Self {
        Self {
            child,
            provisioned_fixture: false,
        }
    }

    /// The expected cgroup is independently derived from this QA supervisor.
    #[cfg(test)]
    pub(crate) fn new_provisioned_fixture(child: Child) -> Self {
        Self {
            child,
            provisioned_fixture: true,
        }
    }

    pub async fn run(
        mut self,
        route: ApplicationRoute,
        consent: bool,
    ) -> Result<(u64, u64), SupervisorError> {
        let result = self.run_inner(route, consent).await;
        // On a prepared fixture's normal path, stdin closure requests
        // ordered teardown; allow the controller to finish its durable
        // release before escalating to SIGKILL. Cancellation still uses Drop.
        if self.provisioned_fixture {
            drop(self.child.stdin.take());
            if let Ok(Ok(status)) = timeout(HANDOFF_TIMEOUT, self.child.wait()).await {
                return if status.success() {
                    result
                } else {
                    result.and(Err(SupervisorError::Stop))
                };
            }
        }
        // Reap on all normal/error paths. Drop remains the cancellation
        // fallback, where synchronous confirmation is not possible.
        if self
            .child
            .try_wait()
            .map_err(|_| SupervisorError::Stop)?
            .is_none()
        {
            self.child.start_kill().map_err(|_| SupervisorError::Stop)?;
        }
        timeout(HANDOFF_TIMEOUT, self.child.wait())
            .await
            .map_err(|_| SupervisorError::Stop)?
            .map_err(|_| SupervisorError::Stop)?;
        result
    }

    async fn run_inner(
        &mut self,
        route: ApplicationRoute,
        consent: bool,
    ) -> Result<(u64, u64), SupervisorError> {
        if !consent {
            return Err(SupervisorError::ConsentRequired);
        }
        let (stream, peer) = timeout(HANDOFF_TIMEOUT, self.accept_peer())
            .await
            .map_err(|_| SupervisorError::NotReady)??;
        // Child::wait closes stdin automatically. Keep the supervision
        // pipe independently owned throughout the active bridge.
        let _control = self.child.stdin.take().ok_or(SupervisorError::Invalid)?;
        tokio::select! {
            biased;
            _ = self.child.wait() => Err(SupervisorError::NativeSessionStopped),
            result = bridge_owned_transport(route,stream,peer,true) => result,
        }
    }

    async fn accept_peer(
        &mut self,
    ) -> Result<(UnixStream, AttestedTransportPeer), SupervisorError> {
        let supervisor = self.child.id().ok_or(SupervisorError::Exited)?;
        let stdout = self.child.stdout.take().ok_or(SupervisorError::Invalid)?;
        let mut reader = BufReader::new(stdout);
        // Bound the readiness record instead of accepting an unbounded line.
        let mut ready = Vec::new();
        loop {
            let byte = reader
                .read_u8()
                .await
                .map_err(|_| SupervisorError::Exited)?;
            if byte == b'\n' {
                break;
            }
            if ready.len() >= 32 {
                return Err(SupervisorError::Invalid);
            }
            ready.push(byte);
        }
        let pid = std::str::from_utf8(&ready)
            .ok()
            .and_then(|s| s.strip_prefix("READY "))
            .and_then(|s| s.parse().ok())
            .ok_or(SupervisorError::Invalid)?;
        let uid = rustix::process::geteuid().as_raw();
        let peer = if self.provisioned_fixture {
            AttestedTransportPeer::capture_provisioned(pid, uid, supervisor)?
        } else {
            AttestedTransportPeer::capture(pid, uid, supervisor)?
        };
        let dir = tempfile::tempdir().map_err(|_| SupervisorError::Runtime)?;
        let path = dir.path().join("transport.sock");
        let listener = UnixListener::bind(&path).map_err(|_| SupervisorError::Runtime)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| SupervisorError::Runtime)?;
        let mut key = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *key)
            .map_err(|_| SupervisorError::Runtime)?;
        let encoded = Zeroizing::new(hex::encode(key.as_slice()));
        let delivery = Zeroizing::new(format!("{}\n{}\n", path.display(), encoded.as_str()));
        let control = self.child.stdin.as_mut().ok_or(SupervisorError::Invalid)?;
        control
            .write_all(delivery.as_bytes())
            .await
            .map_err(|_| SupervisorError::Exited)?;
        let (mut stream, _) = listener
            .accept()
            .await
            .map_err(|_| SupervisorError::Runtime)?;
        let cred = stream
            .peer_cred()
            .map_err(|_| SupervisorError::IdentityMismatch)?;
        if cred.uid() != uid || cred.pid().and_then(|p| u32::try_from(p).ok()) != Some(pid) {
            return Err(SupervisorError::IdentityMismatch);
        }
        // Remove the listener before authenticating any payload. Any queued
        // connections are discarded; no second admission can occur.
        drop(listener);
        std::fs::remove_file(&path).map_err(|_| SupervisorError::Runtime)?;
        peer.verify()?;
        authenticate(&mut stream, &key).await?;
        peer.verify()?;
        Ok((stream, peer))
    }
}

impl Drop for OwnedTransportSession {
    fn drop(&mut self) {
        // Also covers cancellation of the async future. The trusted
        // supervisor's parent-death chain owns descendant teardown.
        let _ = self.child.start_kill();
    }
}

async fn authenticate(stream: &mut UnixStream, secret: &[u8; 32]) -> Result<(), SupervisorError> {
    let rejected = |_| SupervisorError::IdentityMismatch;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut client = [0u8; 32];
    stream.read_exact(&mut client).await.map_err(rejected)?;
    let mut server = [0u8; 32];
    SystemRandom::new()
        .fill(&mut server)
        .map_err(|_| SupervisorError::Runtime)?;
    stream.write_all(&server).await.map_err(rejected)?;
    let mut proof = [0u8; 32];
    stream.read_exact(&mut proof).await.map_err(rejected)?;
    let transcript = [client, server].concat();
    hmac::verify(
        &key,
        &[b"owned-client:".as_slice(), &transcript].concat(),
        &proof,
    )
    .map_err(|_| SupervisorError::IdentityMismatch)?;
    let reply = hmac::sign(&key, &[b"owned-server:".as_slice(), &transcript].concat());
    stream.write_all(reply.as_ref()).await.map_err(rejected)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn invalid_proof_is_rejected_before_payload() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(async move { authenticate(&mut server, &[7; 32]).await });
        client.write_all(&[8; 32]).await.unwrap();
        let mut nonce = [0; 32];
        client.read_exact(&mut nonce).await.unwrap();
        client.write_all(&[0; 32]).await.unwrap();
        assert!(matches!(
            task.await.unwrap(),
            Err(SupervisorError::IdentityMismatch)
        ));
        assert_eq!(client.read(&mut nonce).await.unwrap(), 0);
    }
    #[tokio::test]
    async fn proof_is_bound_to_fresh_server_nonce() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &[7; 32]);
        let client_nonce = [8; 32];
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(async move { authenticate(&mut server, &[7; 32]).await });
        client.write_all(&client_nonce).await.unwrap();
        let mut nonce = [0; 32];
        client.read_exact(&mut nonce).await.unwrap();
        let transcript = [client_nonce, nonce].concat();
        let proof = hmac::sign(&key, &[b"owned-client:".as_slice(), &transcript].concat());
        client.write_all(proof.as_ref()).await.unwrap();
        let mut server_proof = [0; 32];
        client.read_exact(&mut server_proof).await.unwrap();
        hmac::verify(
            &key,
            &[b"owned-server:".as_slice(), &transcript].concat(),
            &server_proof,
        )
        .unwrap();
        task.await.unwrap().unwrap();
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(async move { authenticate(&mut server, &[7; 32]).await });
        client.write_all(&client_nonce).await.unwrap();
        client.read_exact(&mut nonce).await.unwrap();
        client.write_all(proof.as_ref()).await.unwrap();
        assert!(matches!(
            task.await.unwrap(),
            Err(SupervisorError::IdentityMismatch)
        ));
    }
}
