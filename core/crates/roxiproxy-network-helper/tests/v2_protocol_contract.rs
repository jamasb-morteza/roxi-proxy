#![cfg(target_os = "linux")]
use roxiproxy_core::providers::models::{
    DaemonAdmissionTranscript, DaemonIncarnationChallenge, DaemonIncarnationHandle,
    DaemonIncarnationSecret, sign_daemon_admission,
};
use roxiproxy_ipc::{
    adapters::{read_frame, write_frame},
    dto::{
        DaemonAdmissionProofDto, DnsStrategyV2, NETWORK_HELPER_VERSION_V2, NetworkHelperMethodV2,
        NetworkHelperRefusalCode, NetworkHelperReplyV2, NetworkHelperRequestV2,
        NetworkHelperResponseV2, ProviderBridgeBindingV2Dto, RevokeReasonV2, TunRouteModeV2,
        WholeDeviceTunStatusV2Dto,
    },
};
use roxiproxy_network_helper::{
    adapters::{
        DaemonIncarnationVerifier,
        v2_admission::{verify_v2_activate_admission, verify_v2_provision_admission},
    },
    contracts::{ActivateRouteParams, NetworkHelperV2Controller, ProvisionScopeParams},
    errors::HelperError,
    handlers::{serve_connection, serve_connection_with_v2},
    models::Owner,
};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use std::net::{IpAddr, Ipv4Addr};
use std::{
    collections::HashMap,
    fs::{self, File},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::UnixStream};

const WAIT: Duration = Duration::from_secs(4);
const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const DIGEST_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const DIGEST_D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn acquire_test_lock(runtime: &Path) -> (File, (u64, u64)) {
    let lock_path = runtime.join("daemon.lock");
    let fd = open(
        &lock_path,
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .unwrap();
    let file = File::from(fd);
    flock(&file, FlockOperation::NonBlockingLockExclusive).unwrap();
    let meta = file.metadata().unwrap();
    (file, (meta.dev(), meta.ino()))
}

fn signed_proof(
    handle: &DaemonIncarnationHandle,
    slot: u64,
    generation: u64,
    profile_id: &str,
    profile_revision: u64,
    bridge_digest: &str,
    argv_digest: &str,
) -> DaemonAdmissionProofDto {
    let meta = handle.metadata();
    let challenge = DaemonIncarnationChallenge::generate(slot, generation).unwrap();
    let transcript = DaemonAdmissionTranscript {
        boot_id: meta.boot_id,
        slot,
        generation,
        application_id: "org.example.ChatGPT".to_owned(),
        application_revision: 3,
        group_id: Some("group-ai".to_owned()),
        group_revision: Some(2),
        profile_id: profile_id.to_owned(),
        profile_revision,
        identity_review_digest: DIGEST_A.to_owned(),
        instance_fingerprint: DIGEST_B.to_owned(),
        expanded_argv_digest: argv_digest.to_owned(),
        real_executable_path: meta.executable_path.clone(),
        real_executable_stamp: meta.executable_stamp.clone(),
        bridge_digest: bridge_digest.to_owned(),
    };
    let proof = sign_daemon_admission(
        handle.secret(),
        meta.incarnation_id,
        &challenge,
        &transcript,
    )
    .unwrap();
    DaemonAdmissionProofDto {
        incarnation_id_hex: hex::encode(proof.incarnation_id),
        challenge_nonce_hex: hex::encode(proof.challenge_nonce),
        tag_hex: hex::encode(proof.tag),
        boot_id_hex: hex::encode(meta.boot_id),
        application_id: transcript.application_id,
        application_revision: transcript.application_revision,
        group_id: transcript.group_id,
        group_revision: transcript.group_revision,
        profile_id: transcript.profile_id,
        profile_revision: transcript.profile_revision,
        identity_review_digest: transcript.identity_review_digest,
        instance_fingerprint: transcript.instance_fingerprint,
        expanded_argv_digest: transcript.expanded_argv_digest,
        real_executable_path: transcript
            .real_executable_path
            .to_string_lossy()
            .into_owned(),
        real_executable_stamp: transcript.real_executable_stamp,
        bridge_digest: transcript.bridge_digest,
    }
}

fn sample_bridge(
    profile_id: &str,
    profile_revision: u64,
    bridge_digest: &str,
) -> ProviderBridgeBindingV2Dto {
    ProviderBridgeBindingV2Dto {
        profile_id: profile_id.to_owned(),
        profile_revision,
        bridge_generation: "bridge-gen-1".to_owned(),
        egress_ifname: "rp_sel0".to_owned(),
        has_ipv4: true,
        has_ipv6: true,
        bridge_digest: bridge_digest.to_owned(),
    }
}

async fn exchange_status_mode(req: NetworkHelperRequestV2) -> NetworkHelperReplyV2 {
    let (mut client, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection(server, uid()));
    write_frame(&mut client, &req, WAIT).await.unwrap();
    let resp: NetworkHelperResponseV2 = read_frame(&mut client, WAIT).await.unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(resp.id, req.id);
    assert_eq!(resp.version, NETWORK_HELPER_VERSION_V2);
    resp.reply
}

#[derive(Clone)]
struct SessionState {
    lease_id: String,
    revision: u64,
    active: bool,
}

/// Test controller wired to a real `DaemonIncarnationVerifier`.
struct AdmittedTestController {
    verifier: Arc<DaemonIncarnationVerifier>,
    sessions: Mutex<HashMap<(u64, u64), SessionState>>,
}

impl NetworkHelperV2Controller for AdmittedTestController {
    fn status(&self, _owner: Owner) -> NetworkHelperReplyV2 {
        let count = self.sessions.lock().unwrap().len() as u32;
        NetworkHelperReplyV2::Status {
            routing_enabled: true,
            mutation_supported: true,
            ipc_version: NETWORK_HELPER_VERSION_V2,
            active_sessions: count,
        }
    }

    fn provision_anchored_scope(
        &self,
        _owner: Owner,
        params: ProvisionScopeParams<'_>,
    ) -> NetworkHelperReplyV2 {
        if let Err(code) = verify_v2_provision_admission(
            &self.verifier,
            params.slot,
            params.generation,
            params.proof,
            params.reviewed_executable_stamp,
            params.argv_digest,
        ) {
            return NetworkHelperReplyV2::refused(code, "admission rejected");
        }
        let mut sessions = self.sessions.lock().unwrap();
        if sessions.keys().any(|(s, _)| *s == params.slot) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::ScopeOccupied,
                "slot already occupied",
            );
        }
        let lease_id = format!("lease-{}-{}", params.slot, params.generation);
        sessions.insert(
            (params.slot, params.generation),
            SessionState {
                lease_id: lease_id.clone(),
                revision: 1,
                active: false,
            },
        );
        NetworkHelperReplyV2::Quarantined {
            slot: params.slot,
            generation: params.generation,
            lease_id,
            revision: 1,
            review_digest: params.review_digest.to_owned(),
        }
    }

    fn activate_anchored_route(
        &self,
        _owner: Owner,
        params: ActivateRouteParams<'_>,
    ) -> NetworkHelperReplyV2 {
        let binding = params.provider_bridge_binding;
        if let Err(code) = verify_v2_activate_admission(
            &self.verifier,
            params.slot,
            params.generation,
            params.proof,
            &binding.profile_id,
            binding.profile_revision,
            &binding.bridge_digest,
        ) {
            return NetworkHelperReplyV2::refused(code, "activation admission rejected");
        }
        let mut sessions = self.sessions.lock().unwrap();
        let Some(state) = sessions.get_mut(&(params.slot, params.generation)) else {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "no quarantined scope for slot/generation",
            );
        };
        state.revision += 1;
        state.active = true;
        NetworkHelperReplyV2::Activated {
            slot: params.slot,
            generation: params.generation,
            lease_id: state.lease_id.clone(),
            revision: state.revision,
            route_spec_digest: params.route_spec_digest.to_owned(),
            dns_strategy: params.dns_strategy,
        }
    }

    fn verify_live_session(
        &self,
        _owner: Owner,
        slot: u64,
        generation: u64,
        lease_id: &str,
        expected_revision: u64,
    ) -> NetworkHelperReplyV2 {
        if self.verifier.verify_live_incarnation().is_err() {
            return NetworkHelperReplyV2::DegradedUnverified {
                slot,
                generation,
                lease_id: lease_id.to_owned(),
                code: NetworkHelperRefusalCode::IncarnationRejected,
                detail: "daemon incarnation is no longer live".to_owned(),
            };
        }
        let sessions = self.sessions.lock().unwrap();
        let Some(state) = sessions.get(&(slot, generation)) else {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "unknown session",
            );
        };
        if state.lease_id != lease_id || state.revision != expected_revision {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::RevisionStale,
                "session lease or revision mismatch",
            );
        }
        NetworkHelperReplyV2::Verified {
            slot,
            generation,
            lease_id: lease_id.to_owned(),
            revision: state.revision,
            egress_packets: 12,
            leak_packets: 0,
        }
    }

    fn revoke_anchored_route(
        &self,
        _owner: Owner,
        slot: u64,
        generation: u64,
        lease_id: &str,
        reason: RevokeReasonV2,
    ) -> NetworkHelperReplyV2 {
        let mut sessions = self.sessions.lock().unwrap();
        let Some(state) = sessions.get_mut(&(slot, generation)) else {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "unknown session",
            );
        };
        if state.lease_id != lease_id {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "lease mismatch",
            );
        }
        state.active = false;
        state.revision += 1;
        NetworkHelperReplyV2::Revoked {
            slot,
            generation,
            lease_id: lease_id.to_owned(),
            reason,
        }
    }

    fn release_anchored_scope(
        &self,
        _owner: Owner,
        slot: u64,
        generation: u64,
        lease_id: &str,
    ) -> NetworkHelperReplyV2 {
        let mut sessions = self.sessions.lock().unwrap();
        match sessions.get(&(slot, generation)) {
            Some(state) if state.lease_id == lease_id && !state.active => {
                sessions.remove(&(slot, generation));
                NetworkHelperReplyV2::Released {
                    slot,
                    generation,
                    lease_id: lease_id.to_owned(),
                }
            }
            _ => NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "cannot release active or unknown scope",
            ),
        }
    }

    fn whole_device_tun_status(&self, _owner: Owner) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::WholeDeviceTunStatus(WholeDeviceTunStatusV2Dto::inactive(
            "test inactive",
        ))
    }

    fn start_whole_device_tun(
        &self,
        _owner: Owner,
        profile_id: &str,
        profile_revision: u64,
        loopback_port: u16,
        bypass_ips: &[IpAddr],
        route_mode: TunRouteModeV2,
    ) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::WholeDeviceTunStatus(WholeDeviceTunStatusV2Dto {
            active: true,
            interface_up: true,
            interface_name: "roxi0".to_owned(),
            profile_id: profile_id.to_owned(),
            profile_revision,
            loopback_port: Some(loopback_port),
            route_mode,
            udp_mode: "rejected_except_dns".to_owned(),
            bypass_count: bypass_ips.len() as u16,
            detail: "test active".to_owned(),
            kill_switch_armed: false,
        })
    }

    fn stop_whole_device_tun(&self, _owner: Owner) -> NetworkHelperReplyV2 {
        NetworkHelperReplyV2::WholeDeviceTunStatus(WholeDeviceTunStatusV2Dto::inactive(
            "test stopped",
        ))
    }
}

async fn exchange_with(
    controller: &AdmittedTestController,
    req: NetworkHelperRequestV2,
) -> NetworkHelperReplyV2 {
    let (mut client, server) = UnixStream::pair().unwrap();
    write_frame(&mut client, &req, WAIT).await.unwrap();
    serve_connection_with_v2(server, uid(), controller)
        .await
        .unwrap();
    let resp: NetworkHelperResponseV2 = read_frame(&mut client, WAIT).await.unwrap();
    assert_eq!(resp.id, req.id);
    assert_eq!(resp.version, NETWORK_HELPER_VERSION_V2);
    resp.reply
}

#[tokio::test]
async fn capability_free_status_mode_keeps_v2_mutations_disabled_and_validates_inputs() {
    let status = exchange_status_mode(NetworkHelperRequestV2 {
        version: NETWORK_HELPER_VERSION_V2,
        id: 1,
        body: NetworkHelperMethodV2::Status {},
    })
    .await;
    assert_eq!(
        status,
        NetworkHelperReplyV2::Status {
            routing_enabled: false,
            mutation_supported: false,
            ipc_version: 2,
            active_sessions: 0,
        }
    );

    // Zero id rejected.
    assert!(matches!(
        exchange_status_mode(NetworkHelperRequestV2 {
            version: NETWORK_HELPER_VERSION_V2,
            id: 0,
            body: NetworkHelperMethodV2::Status {},
        })
        .await,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::InvalidRequest,
            ..
        }
    ));

    // Unknown field in v2 rejected at frame boundary.
    let (mut client, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(serve_connection(server, uid()));
    let bad = br#"{"version":2,"id":1,"body":{"method":"status","extra":true}}"#;
    client.write_u32(bad.len() as u32).await.unwrap();
    client.write_all(bad).await.unwrap();
    assert!(matches!(task.await.unwrap(), Err(HelperError::Frame(_))));

    // Missing consent fails closed before hitting controller.
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().canonicalize().unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let (_lock, lock_id) = acquire_test_lock(&runtime);
    let euid = rustix::process::geteuid().as_raw();
    let effective_uid = if euid == 0 { Some(1000) } else { None };
    let handle =
        DaemonIncarnationHandle::publish_for_current_process(&runtime, lock_id, effective_uid)
            .unwrap();
    let stamp = handle.metadata().executable_stamp.clone();
    let proof = signed_proof(&handle, 1, 1, "prof-1", 1, DIGEST_C, DIGEST_D);

    // Debug output must redact HMAC tag.
    let debug_text = format!("{proof:?}");
    assert!(!debug_text.contains(&proof.tag_hex));
    assert!(debug_text.contains("tag_redacted"));

    assert!(matches!(
        exchange_status_mode(NetworkHelperRequestV2 {
            version: NETWORK_HELPER_VERSION_V2,
            id: 2,
            body: NetworkHelperMethodV2::ProvisionAnchoredScope {
                slot: 1,
                generation: 1,
                review_digest: DIGEST_A.to_owned(),
                consent: false,
                daemon_admission_proof: proof.clone(),
                reviewed_executable_stamp: stamp.clone(),
                argv_digest: DIGEST_D.to_owned(),
            },
        })
        .await,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::ConsentRequired,
            ..
        }
    ));

    // Even with valid consent and proof, capability-free mode refuses mutation.
    assert!(matches!(
        exchange_status_mode(NetworkHelperRequestV2 {
            version: NETWORK_HELPER_VERSION_V2,
            id: 3,
            body: NetworkHelperMethodV2::ProvisionAnchoredScope {
                slot: 1,
                generation: 1,
                review_digest: DIGEST_A.to_owned(),
                consent: true,
                daemon_admission_proof: proof,
                reviewed_executable_stamp: stamp,
                argv_digest: DIGEST_D.to_owned(),
            },
        })
        .await,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::MutationDisabled,
            ..
        }
    ));
}

#[tokio::test]
async fn v2_lifecycle_enforces_real_daemon_incarnation_replay_stamp_and_revision_fences() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().canonicalize().unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let (lock_file, lock_id) = acquire_test_lock(&runtime);
    let euid = rustix::process::geteuid().as_raw();
    let effective_uid = if euid == 0 { Some(1000) } else { None };
    let fixture = euid == 0;
    let allowed_uid = effective_uid.unwrap_or(euid);

    let handle =
        DaemonIncarnationHandle::publish_for_current_process(&runtime, lock_id, effective_uid)
            .unwrap();
    let secret_hex = hex::encode(handle.secret().as_bytes());
    let secret = DaemonIncarnationSecret::from_bytes(*handle.secret().as_bytes()).unwrap();
    let self_exe = fs::canonicalize("/proc/self/exe").unwrap();
    let verifier = Arc::new(
        DaemonIncarnationVerifier::new(
            &runtime,
            &self_exe,
            handle.metadata().clone(),
            secret,
            allowed_uid,
            fixture,
        )
        .unwrap(),
    );
    let controller = AdmittedTestController {
        verifier,
        sessions: Mutex::new(HashMap::new()),
    };
    let stamp = handle.metadata().executable_stamp.clone();

    // 1. Mismatched executable stamp rejected before controller.
    let mut bad_stamp = stamp.clone();
    bad_stamp.inode = bad_stamp.inode.wrapping_add(1);
    let p_bad_stamp = signed_proof(&handle, 1, 1, "prof-1", 1, DIGEST_C, DIGEST_D);
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 1,
                body: NetworkHelperMethodV2::ProvisionAnchoredScope {
                    slot: 1,
                    generation: 1,
                    review_digest: DIGEST_A.to_owned(),
                    consent: true,
                    daemon_admission_proof: p_bad_stamp,
                    reviewed_executable_stamp: bad_stamp,
                    argv_digest: DIGEST_D.to_owned(),
                },
            }
        )
        .await,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::ExecutableRejected,
            ..
        }
    ));

    // 2. Provision with valid single-use proof succeeds.
    let provision_proof = signed_proof(&handle, 1, 1, "prof-1", 1, DIGEST_C, DIGEST_D);
    let quarantined = exchange_with(
        &controller,
        NetworkHelperRequestV2 {
            version: NETWORK_HELPER_VERSION_V2,
            id: 2,
            body: NetworkHelperMethodV2::ProvisionAnchoredScope {
                slot: 1,
                generation: 1,
                review_digest: DIGEST_A.to_owned(),
                consent: true,
                daemon_admission_proof: provision_proof.clone(),
                reviewed_executable_stamp: stamp.clone(),
                argv_digest: DIGEST_D.to_owned(),
            },
        },
    )
    .await;
    let lease_id = match quarantined {
        NetworkHelperReplyV2::Quarantined {
            lease_id, revision, ..
        } => {
            assert_eq!(revision, 1);
            lease_id
        }
        other => panic!("expected Quarantined, got {other:?}"),
    };

    // 3. Replaying the same proof must be refused as IncarnationRejected.
    let replayed = exchange_with(
        &controller,
        NetworkHelperRequestV2 {
            version: NETWORK_HELPER_VERSION_V2,
            id: 3,
            body: NetworkHelperMethodV2::ProvisionAnchoredScope {
                slot: 1,
                generation: 1,
                review_digest: DIGEST_A.to_owned(),
                consent: true,
                daemon_admission_proof: provision_proof,
                reviewed_executable_stamp: stamp.clone(),
                argv_digest: DIGEST_D.to_owned(),
            },
        },
    )
    .await;
    assert!(matches!(
        replayed,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::IncarnationRejected,
            ..
        }
    ));

    // 4. Second provision in occupied slot with fresh proof is refused as ScopeOccupied.
    let dup_slot_proof = signed_proof(&handle, 1, 2, "prof-1", 1, DIGEST_C, DIGEST_D);
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 4,
                body: NetworkHelperMethodV2::ProvisionAnchoredScope {
                    slot: 1,
                    generation: 2,
                    review_digest: DIGEST_A.to_owned(),
                    consent: true,
                    daemon_admission_proof: dup_slot_proof,
                    reviewed_executable_stamp: stamp,
                    argv_digest: DIGEST_D.to_owned(),
                },
            }
        )
        .await,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::ScopeOccupied,
            ..
        }
    ));

    // 5. Mismatched profile revision between proof and bridge fails closed as RevisionStale.
    let stale_proof = signed_proof(&handle, 1, 1, "prof-1", 1, DIGEST_C, DIGEST_D);
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 5,
                body: NetworkHelperMethodV2::ActivateAnchoredRoute {
                    slot: 1,
                    generation: 1,
                    route_spec_digest: DIGEST_B.to_owned(),
                    provider_bridge_binding: sample_bridge("prof-1", 2, DIGEST_C),
                    dns_strategy: DnsStrategyV2::ProviderOnly,
                    consent: true,
                    daemon_admission_proof: stale_proof,
                },
            }
        )
        .await,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::RevisionStale,
            ..
        }
    ));

    // 6. Activate with fresh matching proof succeeds.
    let activate_proof = signed_proof(&handle, 1, 1, "prof-1", 1, DIGEST_C, DIGEST_D);
    let activated = exchange_with(
        &controller,
        NetworkHelperRequestV2 {
            version: NETWORK_HELPER_VERSION_V2,
            id: 6,
            body: NetworkHelperMethodV2::ActivateAnchoredRoute {
                slot: 1,
                generation: 1,
                route_spec_digest: DIGEST_B.to_owned(),
                provider_bridge_binding: sample_bridge("prof-1", 1, DIGEST_C),
                dns_strategy: DnsStrategyV2::ProviderOnly,
                consent: true,
                daemon_admission_proof: activate_proof,
            },
        },
    )
    .await;
    let encoded_activated = serde_json::to_string(&activated).unwrap();
    assert!(!encoded_activated.contains(&secret_hex));
    assert!(matches!(
        activated,
        NetworkHelperReplyV2::Activated {
            revision: 2,
            dns_strategy: DnsStrategyV2::ProviderOnly,
            ..
        }
    ));

    // 7. Verify live session succeeds for matching revision and rejects stale revision.
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 7,
                body: NetworkHelperMethodV2::VerifyLiveSession {
                    slot: 1,
                    generation: 1,
                    lease_id: lease_id.clone(),
                    expected_revision: 2,
                },
            }
        )
        .await,
        NetworkHelperReplyV2::Verified {
            revision: 2,
            egress_packets: 12,
            leak_packets: 0,
            ..
        }
    ));
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 8,
                body: NetworkHelperMethodV2::VerifyLiveSession {
                    slot: 1,
                    generation: 1,
                    lease_id: lease_id.clone(),
                    expected_revision: 1,
                },
            }
        )
        .await,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::RevisionStale,
            ..
        }
    ));

    // 8. Release while active is refused.
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 9,
                body: NetworkHelperMethodV2::ReleaseAnchoredScope {
                    slot: 1,
                    generation: 1,
                    lease_id: lease_id.clone(),
                },
            }
        )
        .await,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::AnchorInvalid,
            ..
        }
    ));

    // 9. Dropping daemon.lock turns VerifyLiveSession into DegradedUnverified.
    drop(lock_file);
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 10,
                body: NetworkHelperMethodV2::VerifyLiveSession {
                    slot: 1,
                    generation: 1,
                    lease_id: lease_id.clone(),
                    expected_revision: 2,
                },
            }
        )
        .await,
        NetworkHelperReplyV2::DegradedUnverified {
            code: NetworkHelperRefusalCode::IncarnationRejected,
            ..
        }
    ));

    // 10. Revoke and release succeed cleanly.
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 11,
                body: NetworkHelperMethodV2::RevokeAnchoredRoute {
                    slot: 1,
                    generation: 1,
                    lease_id: lease_id.clone(),
                    reason: RevokeReasonV2::DaemonExited,
                },
            }
        )
        .await,
        NetworkHelperReplyV2::Revoked {
            reason: RevokeReasonV2::DaemonExited,
            ..
        }
    ));
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 12,
                body: NetworkHelperMethodV2::ReleaseAnchoredScope {
                    slot: 1,
                    generation: 1,
                    lease_id,
                },
            }
        )
        .await,
        NetworkHelperReplyV2::Released { .. }
    ));

    // 11. Whole-device TUN methods enforce consent & validation cleanly.
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 13,
                body: NetworkHelperMethodV2::StartWholeDeviceTun {
                    profile_id: "prof-1".to_owned(),
                    profile_revision: 1,
                    loopback_port: 37759,
                    bypass_ips: vec![IpAddr::V4(Ipv4Addr::new(31, 77, 17, 191))],
                    route_mode: TunRouteModeV2::Global,
                    consent: false,
                },
            }
        )
        .await,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::ConsentRequired,
            ..
        }
    ));
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 14,
                body: NetworkHelperMethodV2::StartWholeDeviceTun {
                    profile_id: "prof-1".to_owned(),
                    profile_revision: 1,
                    loopback_port: 37759,
                    bypass_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                    route_mode: TunRouteModeV2::Global,
                    consent: true,
                },
            }
        )
        .await,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::InvalidRequest,
            ..
        }
    ));
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 15,
                body: NetworkHelperMethodV2::StartWholeDeviceTun {
                    profile_id: "prof-1".to_owned(),
                    profile_revision: 1,
                    loopback_port: 37759,
                    bypass_ips: vec![IpAddr::V4(Ipv4Addr::new(31, 77, 17, 191))],
                    route_mode: TunRouteModeV2::Global,
                    consent: true,
                },
            }
        )
        .await,
        NetworkHelperReplyV2::WholeDeviceTunStatus(WholeDeviceTunStatusV2Dto {
            active: true,
            interface_up: true,
            ..
        })
    ));
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 16,
                body: NetworkHelperMethodV2::StopWholeDeviceTun { consent: false },
            }
        )
        .await,
        NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::ConsentRequired,
            ..
        }
    ));
    assert!(matches!(
        exchange_with(
            &controller,
            NetworkHelperRequestV2 {
                version: NETWORK_HELPER_VERSION_V2,
                id: 17,
                body: NetworkHelperMethodV2::StopWholeDeviceTun { consent: true },
            }
        )
        .await,
        NetworkHelperReplyV2::WholeDeviceTunStatus(WholeDeviceTunStatusV2Dto {
            active: false,
            interface_up: false,
            ..
        })
    ));
}
