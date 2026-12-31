//! Opt-in daemon client adapter for `roxiproxy-network-helper --service-v2` (`RP-06B.07`).
//! Signs fresh single-use HMAC admission proofs strictly in memory using the
//! daemon's live `DaemonIncarnationHandle`; the secret never crosses IPC v2.
use crate::dto::{
    HelperV2ActivateRequest, HelperV2ClientConfig, HelperV2ProvisionRequest, HelperV2ScopeTarget,
    HelperV2SessionHandle,
};
use roxiproxy_core::providers::models::{
    DaemonAdmissionTranscript, DaemonIncarnationChallenge, DaemonIncarnationHandle,
};
use roxiproxy_ipc::{
    adapters::{
        network_helper_register_incarnation_for_peer, network_helper_send_v2_for_peer,
        network_helper_status_v2_for_peer,
    },
    dto::{
        DAEMON_HANDOFF_SCHEMA_VERSION, DaemonAdmissionProofDto, DaemonIncarnationRegistration,
        DaemonIncarnationRegistrationReply, NETWORK_HELPER_VERSION_V2, NetworkHelperMethodV2,
        NetworkHelperRefusalCode, NetworkHelperReplyV2, NetworkHelperRequestV2, RevokeReasonV2,
    },
    errors::IpcError,
};
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use zeroize::Zeroizing;

pub struct NetworkHelperV2Client {
    config: HelperV2ClientConfig,
    incarnation: Arc<DaemonIncarnationHandle>,
    next_id: AtomicU64,
}

impl fmt::Debug for NetworkHelperV2Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkHelperV2Client")
            .field("service_socket", &self.config.service_socket)
            .field("handoff_socket", &self.config.handoff_socket)
            .field("expected_uid", &self.config.expected_uid)
            .field("expected_pid", &self.config.expected_pid)
            .field("incarnation_redacted", &true)
            .finish()
    }
}

impl NetworkHelperV2Client {
    pub fn new(config: HelperV2ClientConfig, incarnation: Arc<DaemonIncarnationHandle>) -> Self {
        Self {
            config,
            incarnation,
            next_id: AtomicU64::new(1),
        }
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn issue_proof(
        &self,
        target: &HelperV2ScopeTarget,
    ) -> Result<DaemonAdmissionProofDto, IpcError> {
        let meta = self.incarnation.metadata();
        let challenge = DaemonIncarnationChallenge::generate(target.slot, target.generation)
            .map_err(|_| IpcError::UnexpectedResponse)?;
        let transcript = DaemonAdmissionTranscript {
            boot_id: meta.boot_id,
            slot: target.slot,
            generation: target.generation,
            application_id: target.application_id.clone(),
            application_revision: target.application_revision,
            group_id: target.group_id.clone(),
            group_revision: target.group_revision,
            profile_id: target.profile_id.clone(),
            profile_revision: target.profile_revision,
            identity_review_digest: target.identity_review_digest.clone(),
            instance_fingerprint: target.instance_fingerprint.clone(),
            expanded_argv_digest: target.expanded_argv_digest.clone(),
            real_executable_path: target.real_executable_path.clone(),
            real_executable_stamp: target.real_executable_stamp.clone(),
            bridge_digest: target.bridge_digest.clone(),
        };
        let proof = self
            .incarnation
            .sign_admission(&challenge, &transcript)
            .map_err(|_| IpcError::UnexpectedResponse)?;
        let dto = DaemonAdmissionProofDto {
            incarnation_id_hex: hex::encode(proof.incarnation_id),
            challenge_nonce_hex: hex::encode(proof.challenge_nonce),
            tag_hex: hex::encode(proof.tag),
            boot_id_hex: hex::encode(meta.boot_id),
            application_id: target.application_id.clone(),
            application_revision: target.application_revision,
            group_id: target.group_id.clone(),
            group_revision: target.group_revision,
            profile_id: target.profile_id.clone(),
            profile_revision: target.profile_revision,
            identity_review_digest: target.identity_review_digest.clone(),
            instance_fingerprint: target.instance_fingerprint.clone(),
            expanded_argv_digest: target.expanded_argv_digest.clone(),
            real_executable_path: target.real_executable_path.to_string_lossy().into_owned(),
            real_executable_stamp: target.real_executable_stamp.clone(),
            bridge_digest: target.bridge_digest.clone(),
        };
        if !dto.validate() {
            return Err(IpcError::UnexpectedResponse);
        }
        Ok(dto)
    }

    async fn send(&self, body: NetworkHelperMethodV2) -> Result<NetworkHelperReplyV2, IpcError> {
        let request = NetworkHelperRequestV2 {
            version: NETWORK_HELPER_VERSION_V2,
            id: self.alloc_id(),
            body,
        };
        let response = network_helper_send_v2_for_peer(
            &self.config.service_socket,
            self.config.expected_uid,
            self.config.expected_pid,
            &request,
            self.config.deadline,
        )
        .await?;
        Ok(response.reply)
    }

    /// Registers this daemon's ephemeral in-memory secret with `--service-v2`
    /// and verifies the echoed `incarnation_id_hex` matches this handle.
    pub async fn register_incarnation(&self) -> Result<(), IpcError> {
        let secret_hex = Zeroizing::new(hex::encode(self.incarnation.secret().as_bytes()));
        let registration = DaemonIncarnationRegistration {
            schema_version: DAEMON_HANDOFF_SCHEMA_VERSION,
            secret_hex: (*secret_hex).clone(),
        };
        let reply = network_helper_register_incarnation_for_peer(
            &self.config.handoff_socket,
            self.config.expected_uid,
            self.config.expected_pid,
            &registration,
            self.config.deadline,
        )
        .await?;
        let expected_id = hex::encode(self.incarnation.metadata().incarnation_id);
        match reply {
            DaemonIncarnationRegistrationReply::Registered { incarnation_id_hex }
                if incarnation_id_hex == expected_id =>
            {
                Ok(())
            }
            DaemonIncarnationRegistrationReply::Registered { .. } => {
                Err(IpcError::UnauthorizedPeer)
            }
            DaemonIncarnationRegistrationReply::Refused { code, detail } => {
                Err(IpcError::RegistrationRefused {
                    code: format!("{code:?}"),
                    detail,
                })
            }
        }
    }

    pub async fn status(&self) -> Result<NetworkHelperReplyV2, IpcError> {
        network_helper_status_v2_for_peer(
            &self.config.service_socket,
            self.config.expected_uid,
            self.config.expected_pid,
            self.config.deadline,
        )
        .await
    }

    pub async fn provision_anchored_scope(
        &self,
        req: &HelperV2ProvisionRequest,
    ) -> Result<Result<HelperV2SessionHandle, NetworkHelperReplyV2>, IpcError> {
        if !req.consent {
            return Ok(Err(NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::ConsentRequired,
                "explicit consent required before provisioning anchored scope",
            )));
        }
        let proof = self.issue_proof(&req.target)?;
        let reply = self
            .send(NetworkHelperMethodV2::ProvisionAnchoredScope {
                slot: req.target.slot,
                generation: req.target.generation,
                review_digest: req.review_digest.clone(),
                consent: true,
                daemon_admission_proof: proof,
                reviewed_executable_stamp: req.target.real_executable_stamp.clone(),
                argv_digest: req.target.expanded_argv_digest.clone(),
            })
            .await?;
        match reply {
            NetworkHelperReplyV2::Quarantined {
                slot,
                generation,
                lease_id,
                revision,
                ..
            } => Ok(Ok(HelperV2SessionHandle {
                slot,
                generation,
                lease_id,
                revision,
            })),
            other => Ok(Err(other)),
        }
    }

    pub async fn activate_anchored_route(
        &self,
        session: &mut HelperV2SessionHandle,
        req: &HelperV2ActivateRequest,
    ) -> Result<NetworkHelperReplyV2, IpcError> {
        if !req.consent {
            return Ok(NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::ConsentRequired,
                "explicit consent required before activating anchored route",
            ));
        }
        let proof = self.issue_proof(&req.target)?;
        let reply = self
            .send(NetworkHelperMethodV2::ActivateAnchoredRoute {
                slot: req.target.slot,
                generation: req.target.generation,
                route_spec_digest: req.route_spec_digest.clone(),
                provider_bridge_binding: req.provider_bridge_binding.clone(),
                dns_strategy: req.dns_strategy,
                consent: true,
                daemon_admission_proof: proof,
            })
            .await?;
        if let NetworkHelperReplyV2::Activated { revision, .. } = &reply {
            session.revision = *revision;
        }
        Ok(reply)
    }

    pub async fn verify_live_session(
        &self,
        session: &HelperV2SessionHandle,
    ) -> Result<NetworkHelperReplyV2, IpcError> {
        self.send(NetworkHelperMethodV2::VerifyLiveSession {
            slot: session.slot,
            generation: session.generation,
            lease_id: session.lease_id.clone(),
            expected_revision: session.revision,
        })
        .await
    }

    pub async fn revoke_anchored_route(
        &self,
        session: &HelperV2SessionHandle,
        reason: RevokeReasonV2,
    ) -> Result<NetworkHelperReplyV2, IpcError> {
        self.send(NetworkHelperMethodV2::RevokeAnchoredRoute {
            slot: session.slot,
            generation: session.generation,
            lease_id: session.lease_id.clone(),
            reason,
        })
        .await
    }

    pub async fn release_anchored_scope(
        &self,
        session: &HelperV2SessionHandle,
    ) -> Result<NetworkHelperReplyV2, IpcError> {
        self.send(NetworkHelperMethodV2::ReleaseAnchoredScope {
            slot: session.slot,
            generation: session.generation,
            lease_id: session.lease_id.clone(),
        })
        .await
    }
}
