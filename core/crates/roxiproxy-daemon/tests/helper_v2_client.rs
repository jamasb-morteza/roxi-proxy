#![cfg(target_os = "linux")]

use roxiproxy_core::providers::models::{
    DaemonAdmissionTranscript, DaemonIncarnationChallenge, DaemonIncarnationHandle,
    DaemonIncarnationProof, DaemonIncarnationSecret, FileIdentityStamp, verify_daemon_admission,
};
use roxiproxy_daemon::{
    adapters::NetworkHelperV2Client,
    dto::{
        HelperV2ActivateRequest, HelperV2ClientConfig, HelperV2ProvisionRequest,
        HelperV2ScopeTarget,
    },
};
use roxiproxy_ipc::{
    adapters::{read_frame, write_frame},
    dto::{
        DAEMON_HANDOFF_SCHEMA_VERSION, DaemonIncarnationRegistration,
        DaemonIncarnationRegistrationReply, DnsStrategyV2, NETWORK_HELPER_VERSION_V2,
        NetworkHelperMethodV2, NetworkHelperRefusalCode, NetworkHelperReplyV2,
        NetworkHelperRequestV2, NetworkHelperResponseV2, ProviderBridgeBindingV2Dto,
        RevokeReasonV2,
    },
    errors::IpcError,
};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use std::{fs, os::unix::fs::PermissionsExt, sync::Arc, time::Duration};
use tokio::net::UnixListener;

fn decode_32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str).unwrap().try_into().unwrap()
}

fn make_target(exe_path: std::path::PathBuf) -> HelperV2ScopeTarget {
    HelperV2ScopeTarget {
        slot: 42,
        generation: 1,
        application_id: "desktop:chatgpt.desktop".into(),
        application_revision: 2,
        group_id: Some("group-ai".into()),
        group_revision: Some(1),
        profile_id: "prof-1".into(),
        profile_revision: 3,
        identity_review_digest: "a".repeat(64),
        instance_fingerprint: "b".repeat(64),
        expanded_argv_digest: "c".repeat(64),
        real_executable_path: exe_path,
        real_executable_stamp: FileIdentityStamp {
            device: 1,
            inode: 2,
            size: 1024,
            mtime: 100,
            mtime_nsec: 0,
            ctime: 100,
            ctime_nsec: 0,
            mode: 0o100755,
            uid: 0,
        },
        bridge_digest: "e".repeat(64),
    }
}

#[tokio::test]
async fn daemon_helper_v2_client_handoff_proofs_and_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let runtime_dir = dir.path().canonicalize().unwrap();
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let lock_fd = open(
        runtime_dir.join("daemon.lock"),
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )
    .unwrap();
    flock(&lock_fd, FlockOperation::NonBlockingLockExclusive).unwrap();
    let lock_file = fs::File::from(lock_fd);
    let lock_meta = rustix::fs::fstat(&lock_file).unwrap();
    let handle = Arc::new(
        DaemonIncarnationHandle::publish_for_current_process(
            &runtime_dir,
            (lock_meta.st_dev, lock_meta.st_ino),
            None,
        )
        .unwrap(),
    );

    let uid = rustix::process::geteuid().as_raw();
    let handoff_sock = runtime_dir.join("handoff.sock");
    let service_sock = runtime_dir.join("helper.sock");
    let handoff_listener = UnixListener::bind(&handoff_sock).unwrap();
    let service_listener = UnixListener::bind(&service_sock).unwrap();

    let expected_incarnation_hex = hex::encode(handle.metadata().incarnation_id);
    let expected_secret_hex = hex::encode(handle.secret().as_bytes());
    let expected_boot = handle.metadata().boot_id;
    let secret_bytes = *handle.secret().as_bytes();
    let incarnation_id = handle.metadata().incarnation_id;

    let handoff_task = tokio::spawn(async move {
        // 1. Valid registration.
        let (mut stream, _) = handoff_listener.accept().await.unwrap();
        let reg: DaemonIncarnationRegistration = read_frame(&mut stream, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(reg.schema_version, DAEMON_HANDOFF_SCHEMA_VERSION);
        assert_eq!(reg.secret_hex, expected_secret_hex);
        write_frame(
            &mut stream,
            &DaemonIncarnationRegistrationReply::Registered {
                incarnation_id_hex: expected_incarnation_hex,
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        // 2. Spoofed mismatched incarnation_id_hex reply must be rejected by client.
        let (mut stream, _) = handoff_listener.accept().await.unwrap();
        let _: DaemonIncarnationRegistration = read_frame(&mut stream, Duration::from_secs(2))
            .await
            .unwrap();
        write_frame(
            &mut stream,
            &DaemonIncarnationRegistrationReply::Registered {
                incarnation_id_hex: "f".repeat(64),
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    });

    let service_task = tokio::spawn(async move {
        let mut seen_nonces = std::collections::HashSet::new();
        let secret = DaemonIncarnationSecret::from_bytes(secret_bytes).unwrap();
        for expected_step in 0..6 {
            let (mut stream, _) = service_listener.accept().await.unwrap();
            let req: NetworkHelperRequestV2 = read_frame(&mut stream, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(req.version, NETWORK_HELPER_VERSION_V2);
            let reply = match (expected_step, req.body) {
                (0, NetworkHelperMethodV2::Status {}) => NetworkHelperReplyV2::Status {
                    routing_enabled: true,
                    mutation_supported: true,
                    ipc_version: 2,
                    active_sessions: 0,
                },
                (
                    1,
                    NetworkHelperMethodV2::ProvisionAnchoredScope {
                        slot,
                        generation,
                        review_digest,
                        consent: true,
                        daemon_admission_proof: proof,
                        ..
                    },
                ) => {
                    let nonce = decode_32(&proof.challenge_nonce_hex);
                    assert!(seen_nonces.insert(nonce));
                    let transcript = DaemonAdmissionTranscript {
                        boot_id: expected_boot,
                        slot,
                        generation,
                        application_id: proof.application_id,
                        application_revision: proof.application_revision,
                        group_id: proof.group_id,
                        group_revision: proof.group_revision,
                        profile_id: proof.profile_id,
                        profile_revision: proof.profile_revision,
                        identity_review_digest: proof.identity_review_digest,
                        instance_fingerprint: proof.instance_fingerprint,
                        expanded_argv_digest: proof.expanded_argv_digest,
                        real_executable_path: proof.real_executable_path.into(),
                        real_executable_stamp: proof.real_executable_stamp,
                        bridge_digest: proof.bridge_digest,
                    };
                    let challenge = DaemonIncarnationChallenge {
                        nonce,
                        slot,
                        generation,
                    };
                    let raw_proof = DaemonIncarnationProof {
                        incarnation_id: decode_32(&proof.incarnation_id_hex),
                        challenge_nonce: nonce,
                        tag: decode_32(&proof.tag_hex),
                    };
                    assert!(
                        verify_daemon_admission(
                            &secret,
                            incarnation_id,
                            &challenge,
                            &transcript,
                            &raw_proof,
                        )
                        .is_ok()
                    );
                    NetworkHelperReplyV2::Quarantined {
                        slot,
                        generation,
                        lease_id: "rp2-42-1".into(),
                        revision: 1,
                        review_digest,
                    }
                }
                (
                    2,
                    NetworkHelperMethodV2::ActivateAnchoredRoute {
                        slot,
                        generation,
                        route_spec_digest,
                        dns_strategy,
                        consent: true,
                        daemon_admission_proof: proof,
                        ..
                    },
                ) => {
                    let nonce = decode_32(&proof.challenge_nonce_hex);
                    assert!(
                        seen_nonces.insert(nonce),
                        "each call must use a fresh nonce"
                    );
                    NetworkHelperReplyV2::Activated {
                        slot,
                        generation,
                        lease_id: "rp2-42-1".into(),
                        revision: 2,
                        route_spec_digest,
                        dns_strategy,
                    }
                }
                (
                    3,
                    NetworkHelperMethodV2::VerifyLiveSession {
                        slot,
                        generation,
                        lease_id,
                        expected_revision: 2,
                    },
                ) => NetworkHelperReplyV2::Verified {
                    slot,
                    generation,
                    lease_id,
                    revision: 2,
                    egress_packets: 12,
                    leak_packets: 0,
                },
                (
                    4,
                    NetworkHelperMethodV2::RevokeAnchoredRoute {
                        slot,
                        generation,
                        lease_id,
                        reason,
                    },
                ) => NetworkHelperReplyV2::Revoked {
                    slot,
                    generation,
                    lease_id,
                    reason,
                },
                (
                    5,
                    NetworkHelperMethodV2::ReleaseAnchoredScope {
                        slot,
                        generation,
                        lease_id,
                    },
                ) => NetworkHelperReplyV2::Released {
                    slot,
                    generation,
                    lease_id,
                },
                other => panic!("unexpected step/request: {other:?}"),
            };
            write_frame(
                &mut stream,
                &NetworkHelperResponseV2 {
                    version: NETWORK_HELPER_VERSION_V2,
                    id: req.id,
                    reply,
                },
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        }
    });

    let client = NetworkHelperV2Client::new(
        HelperV2ClientConfig {
            service_socket: service_sock,
            handoff_socket: handoff_sock,
            expected_uid: uid,
            expected_pid: Some(std::process::id()),
            deadline: Duration::from_secs(2),
        },
        handle.clone(),
    );

    // Debug output never exposes secret material.
    let dbg = format!("{client:?}");
    assert!(dbg.contains("incarnation_redacted"));
    assert!(!dbg.contains(&hex::encode(handle.secret().as_bytes())));

    // 1. Handoff succeeds with exact echoed ID, fails closed on mismatch.
    client.register_incarnation().await.unwrap();
    assert!(matches!(
        client.register_incarnation().await,
        Err(IpcError::UnauthorizedPeer)
    ));

    // 2. Status check.
    assert!(matches!(
        client.status().await.unwrap(),
        NetworkHelperReplyV2::Status {
            routing_enabled: true,
            mutation_supported: true,
            ipc_version: 2,
            ..
        }
    ));

    // 3. Provision refuses consent:false locally before hitting the wire.
    let target = make_target(fs::canonicalize(std::env::current_exe().unwrap()).unwrap());
    let no_consent = client
        .provision_anchored_scope(&HelperV2ProvisionRequest {
            target: target.clone(),
            review_digest: "1".repeat(64),
            consent: false,
        })
        .await
        .unwrap();
    assert!(matches!(
        no_consent,
        Err(NetworkHelperReplyV2::Refused {
            code: NetworkHelperRefusalCode::ConsentRequired,
            ..
        })
    ));

    // 4. Full authenticated lifecycle.
    let mut session = client
        .provision_anchored_scope(&HelperV2ProvisionRequest {
            target: target.clone(),
            review_digest: "1".repeat(64),
            consent: true,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.revision, 1);

    let act = client
        .activate_anchored_route(
            &mut session,
            &HelperV2ActivateRequest {
                target,
                route_spec_digest: "2".repeat(64),
                provider_bridge_binding: ProviderBridgeBindingV2Dto {
                    profile_id: "prof-1".into(),
                    profile_revision: 3,
                    bridge_generation: "gen-1".into(),
                    egress_ifname: "roxi0".into(),
                    has_ipv4: true,
                    has_ipv6: false,
                    bridge_digest: "e".repeat(64),
                },
                dns_strategy: DnsStrategyV2::ProviderOnly,
                consent: true,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        act,
        NetworkHelperReplyV2::Activated { revision: 2, .. }
    ));
    assert_eq!(session.revision, 2);

    assert!(matches!(
        client.verify_live_session(&session).await.unwrap(),
        NetworkHelperReplyV2::Verified {
            egress_packets: 12,
            leak_packets: 0,
            ..
        }
    ));
    assert!(matches!(
        client
            .revoke_anchored_route(&session, RevokeReasonV2::OperatorRequested)
            .await
            .unwrap(),
        NetworkHelperReplyV2::Revoked { .. }
    ));
    assert!(matches!(
        client.release_anchored_scope(&session).await.unwrap(),
        NetworkHelperReplyV2::Released { .. }
    ));

    handoff_task.await.unwrap();
    service_task.await.unwrap();
}
