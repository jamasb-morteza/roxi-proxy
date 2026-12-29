//! Use-case actions for `RP-06B.06B.03D` reviewed-executable launch confinement,
//! exact daemon incarnation binding, provider bridge attestation, and zero-shell exec gate.
use crate::{
    adapters::{
        anchored_launch_guard::AnchoredLaunchScopeGuard,
        daemon_incarnation_verifier::DaemonIncarnationVerifier,
    },
    contracts::{
        BackendError, DaemonIncarnationSigner, NamespaceBridgePreparer, ProviderBridgeAttestor,
    },
    dto::AnchoredLaunchConfigDto,
};
use roxiproxy_core::providers::models::{
    InvocationKind, ReviewedExecutable, pin_regular_executable_file,
};
use rustix::fs::{Mode, OFlags, open};
use rustix::stdio::dup2_stdin;
use std::{
    ffi::OsStr,
    fs::{self, File},
    io::Read,
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::Path,
    process::{Command, ExitCode},
    sync::Arc,
};

const MAX_GATE_PAYLOAD_BYTES: usize = 512 * 1024;

pub fn open_anchored_launch_guard(
    config: AnchoredLaunchConfigDto,
    daemon_verifier: Arc<DaemonIncarnationVerifier>,
    daemon_signer: Arc<dyn DaemonIncarnationSigner>,
    bridge_attestor: Arc<dyn ProviderBridgeAttestor>,
    bridge_preparer: Arc<dyn NamespaceBridgePreparer>,
) -> Result<AnchoredLaunchScopeGuard, BackendError> {
    AnchoredLaunchScopeGuard::new_host(
        config,
        daemon_verifier,
        daemon_signer,
        bridge_attestor,
        bridge_preparer,
    )
}

pub fn open_anchored_launch_guard_fixture(
    config: AnchoredLaunchConfigDto,
    daemon_verifier: Arc<DaemonIncarnationVerifier>,
    daemon_signer: Arc<dyn DaemonIncarnationSigner>,
    bridge_attestor: Arc<dyn ProviderBridgeAttestor>,
    bridge_preparer: Arc<dyn NamespaceBridgePreparer>,
) -> Result<AnchoredLaunchScopeGuard, BackendError> {
    AnchoredLaunchScopeGuard::new_fixture(
        config,
        daemon_verifier,
        daemon_signer,
        bridge_attestor,
        bridge_preparer,
    )
}

fn verify_self_dropped_privs() -> Result<(), ()> {
    let status = fs::read_to_string("/proc/self/status").map_err(|_| ())?;
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    if field("NoNewPrivs:") != Some("1") {
        return Err(());
    }
    for cap in ["CapEff:", "CapPrm:", "CapBnd:", "CapInh:", "CapAmb:"] {
        let mask = field(cap)
            .and_then(|v| u64::from_str_radix(v, 16).ok())
            .ok_or(())?;
        if mask != 0 {
            return Err(());
        }
    }
    Ok(())
}

/// Fail-closed entry gate run inside the confined netns/cgroup with all capabilities dropped.
/// Reads bounded `ConfinedExecGatePayload` over stdin, pins reviewed executable stamps,
/// rebinds stdin to `/dev/null`, and execs without invoking any shell.
pub fn run_confined_exec_gate() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(OsStr::new("--confined-exec-gate")) || args.next().is_some() {
        return ExitCode::from(2);
    }
    if verify_self_dropped_privs().is_err() {
        return ExitCode::FAILURE;
    }

    let mut raw = Vec::new();
    if std::io::stdin()
        .take(MAX_GATE_PAYLOAD_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .is_err()
        || raw.is_empty()
        || raw.len() > MAX_GATE_PAYLOAD_BYTES
    {
        return ExitCode::FAILURE;
    }
    let Ok(payload) = serde_json::from_slice::<crate::models::ConfinedExecGatePayload>(&raw) else {
        return ExitCode::FAILURE;
    };
    if payload.schema_version != crate::models::CONFINED_EXEC_GATE_VERSION
        || !payload.program.is_absolute()
        || !payload.real_executable_path.is_absolute()
        || payload.expected_owner_uid == u32::MAX
    {
        return ExitCode::FAILURE;
    }

    let Ok(pinned_real) = ReviewedExecutable::capture_for_owner(
        &payload.real_executable_path,
        payload.expected_owner_uid,
        Some(&payload.real_executable_stamp),
    ) else {
        return ExitCode::FAILURE;
    };

    let Ok(dev_null_fd) = open(Path::new("/dev/null"), OFlags::RDONLY, Mode::empty()) else {
        return ExitCode::FAILURE;
    };
    let dev_null = File::from(dev_null_fd);
    if dup2_stdin(&dev_null).is_err() {
        return ExitCode::FAILURE;
    }
    drop(dev_null);

    match payload.invocation_kind {
        InvocationKind::DirectElf => {
            if payload.program != payload.real_executable_path
                || payload.launch_program_stamp != payload.real_executable_stamp
            {
                return ExitCode::FAILURE;
            }
            let Ok(exe_fd) = open(
                &payload.program,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            ) else {
                return ExitCode::FAILURE;
            };
            let mut exe_file = File::from(exe_fd);
            let Ok(meta) = exe_file.metadata() else {
                return ExitCode::FAILURE;
            };
            if !meta.is_file()
                || roxiproxy_core::providers::models::FileIdentityStamp::from_metadata(&meta)
                    != payload.real_executable_stamp
            {
                return ExitCode::FAILURE;
            }
            let mut magic = [0u8; 4];
            if exe_file.read_exact(&mut magic).is_err() || &magic != b"\x7fELF" {
                return ExitCode::FAILURE;
            }
            if pinned_real.verify().is_err() {
                return ExitCode::FAILURE;
            }
            let mut cmd = Command::new(format!("/proc/self/fd/{}", exe_file.as_raw_fd()));
            cmd.arg0(&payload.program)
                .args(&payload.args)
                .env_clear()
                .envs(&payload.env);
            if let Some(ref wd) = payload.working_directory
                && wd.is_dir()
            {
                cmd.current_dir(wd);
            }
            let _ = cmd.exec();
            ExitCode::FAILURE
        }
        InvocationKind::InterpreterWithPayload => {
            if pin_regular_executable_file(
                &payload.program,
                payload.expected_owner_uid,
                &payload.launch_program_stamp,
            )
            .is_err()
                || pinned_real.verify().is_err()
            {
                return ExitCode::FAILURE;
            }
            let mut cmd = Command::new(&payload.program);
            cmd.args(&payload.args).env_clear().envs(&payload.env);
            if let Some(ref wd) = payload.working_directory
                && wd.is_dir()
            {
                cmd.current_dir(wd);
            }
            let _ = cmd.exec();
            ExitCode::FAILURE
        }
        _ => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        adapters::anchored_launch_guard::{
            load_and_verify_launch_admission, save_launch_admission,
        },
        dto::{
            AnchoredRoutePlanDto, Ipv4RouteTargetDto, Ipv6RouteTargetDto, ProviderBridgeBindingDto,
        },
        models::{
            BridgeAttestationReceipt, ConfinedExecGatePayload, LAUNCH_ADMISSION_VERSION,
            LaunchAdmissionRecord, Owner, ProviderBridgeBinding, RevisionFence, RouteKey,
            RouteOwner, RouteSpec,
        },
    };
    use roxiproxy_core::providers::models::{
        DaemonAdmissionTranscript, DaemonIncarnationChallenge, DaemonIncarnationHandle,
        DaemonIncarnationProof, DaemonIncarnationSecret, EngineId, FileIdentityStamp, ProfileId,
        ProxyOverlayScheme, ProxyOverlaySpec, ScopeGuardStartRequest,
    };
    use std::{
        collections::BTreeMap,
        net::{Ipv4Addr, Ipv6Addr},
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
    };

    struct DummySigner;
    impl DaemonIncarnationSigner for DummySigner {
        fn sign_challenge(
            &self,
            _challenge: &DaemonIncarnationChallenge,
            _transcript: &DaemonAdmissionTranscript,
        ) -> Result<DaemonIncarnationProof, BackendError> {
            Err(BackendError)
        }
    }

    struct DummyAttestor;
    impl ProviderBridgeAttestor for DummyAttestor {
        fn verify_bridge_ready(
            &self,
            _request: &ScopeGuardStartRequest,
            _binding: &ProviderBridgeBinding,
        ) -> Result<BridgeAttestationReceipt, BackendError> {
            Err(BackendError)
        }
    }

    struct DummyPreparer;
    impl NamespaceBridgePreparer for DummyPreparer {
        fn prepare_namespace_bridge(
            &self,
            _key: RouteKey,
            _network_fd: &File,
            _binding: &ProviderBridgeBinding,
        ) -> Result<(), BackendError> {
            Err(BackendError)
        }
    }

    fn valid_plan_dto() -> AnchoredRoutePlanDto {
        AnchoredRoutePlanDto {
            egress_ifname: "rp_sel".to_owned(),
            ipv4: Some(Ipv4RouteTargetDto {
                destination: Ipv4Addr::new(198, 18, 100, 2),
                prefix_len: 32,
                gateway: Some(Ipv4Addr::new(198, 18, 11, 2)),
                source: Some(Ipv4Addr::new(198, 18, 100, 1)),
            }),
            ipv6: Some(Ipv6RouteTargetDto {
                destination: "fd00:100::2".parse::<Ipv6Addr>().unwrap(),
                prefix_len: 128,
                gateway: Some("fd00:11::2".parse::<Ipv6Addr>().unwrap()),
                source: Some("fd00:100::1".parse::<Ipv6Addr>().unwrap()),
            }),
        }
    }

    fn dummy_stamp(uid: u32) -> FileIdentityStamp {
        FileIdentityStamp {
            device: 1,
            inode: 2,
            size: 100,
            mtime: 10,
            mtime_nsec: 0,
            ctime: 10,
            ctime_nsec: 0,
            mode: 0o100700,
            uid,
        }
    }

    #[test]
    fn bridge_dto_and_gate_payload_validation_rejects_invalid_and_redacts_env() {
        let profile_id = "0123456789abcdef0123456789abcdef".to_owned();
        let bad_if = ProviderBridgeBindingDto {
            profile_id: profile_id.clone(),
            profile_revision: 1,
            engine_id: EngineId::Native,
            bridge_generation: "gen-1".to_owned(),
            route_plan: AnchoredRoutePlanDto {
                egress_ifname: "lo".to_owned(),
                ..valid_plan_dto()
            },
            proxy_overlay: None,
        };
        assert!(ProviderBridgeBinding::try_from(bad_if).is_err());

        let bad_gen = ProviderBridgeBindingDto {
            profile_id: profile_id.clone(),
            profile_revision: 1,
            engine_id: EngineId::Native,
            bridge_generation: "../evil".to_owned(),
            route_plan: valid_plan_dto(),
            proxy_overlay: None,
        };
        assert!(ProviderBridgeBinding::try_from(bad_gen).is_err());

        let bad_direct = ProviderBridgeBindingDto {
            profile_id: profile_id.clone(),
            profile_revision: 1,
            engine_id: EngineId::Native,
            bridge_generation: "gen-1".to_owned(),
            route_plan: valid_plan_dto(),
            proxy_overlay: Some(ProxyOverlaySpec {
                scheme: ProxyOverlayScheme::Direct,
                loopback_port: None,
                no_proxy: None,
                apply_chromium_flags: false,
                disable_quic: false,
                explicit_direct_flag: false,
            }),
        };
        assert!(ProviderBridgeBinding::try_from(bad_direct).is_err());

        let good = ProviderBridgeBindingDto {
            profile_id,
            profile_revision: 1,
            engine_id: EngineId::Native,
            bridge_generation: "gen-1".to_owned(),
            route_plan: valid_plan_dto(),
            proxy_overlay: Some(ProxyOverlaySpec {
                scheme: ProxyOverlayScheme::Socks5h,
                loopback_port: Some(49152),
                no_proxy: Some("localhost".to_owned()),
                apply_chromium_flags: false,
                disable_quic: false,
                explicit_direct_flag: false,
            }),
        };
        let parsed = ProviderBridgeBinding::try_from(good).unwrap();
        assert!(!parsed.digest().unwrap().is_empty());

        let mut env = BTreeMap::new();
        env.insert(
            "SECRET_TOKEN".to_owned(),
            "super-sensitive-value".to_owned(),
        );
        let payload = ConfinedExecGatePayload {
            schema_version: crate::models::CONFINED_EXEC_GATE_VERSION,
            program: PathBuf::from("/usr/bin/true"),
            args: Vec::new(),
            env,
            working_directory: None,
            real_executable_path: PathBuf::from("/usr/bin/true"),
            real_executable_stamp: dummy_stamp(0),
            launch_program_stamp: dummy_stamp(0),
            invocation_kind: InvocationKind::DirectElf,
            expected_owner_uid: 1000,
        };
        assert!(!format!("{payload:?}").contains("super-sensitive-value"));

        let mut val = serde_json::to_value(&payload).unwrap();
        val["unexpected_extra"] = serde_json::json!(true);
        assert!(
            serde_json::from_value::<ConfinedExecGatePayload>(val).is_err(),
            "unknown fields must be rejected"
        );
    }

    #[test]
    fn admission_persistence_rejects_tamper_symlinks_hardlinks_and_unsafe_modes() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().canonicalize().unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let record = LaunchAdmissionRecord {
            version: LAUNCH_ADMISSION_VERSION,
            route_spec: RouteSpec {
                key: RouteKey {
                    slot: 1,
                    generation: 1,
                },
                owner: RouteOwner {
                    peer: Owner {
                        uid: 1000,
                        pid: 123,
                    },
                    start_ticks: 10,
                    scope_device: 1,
                    scope_inode: 2,
                    net_device: 3,
                    net_inode: 4,
                    user_device: 5,
                    user_inode: 6,
                    boot_id: [1; 16],
                },
                revisions: RevisionFence {
                    application: 2,
                    group: Some(3),
                    profile: 4,
                },
            },
            daemon_incarnation_id_hex: "aa".repeat(32),
            daemon_pid: 456,
            daemon_start_ticks: 78,
            daemon_executable_stamp: dummy_stamp(uid),
            application_id: "org.example.App".to_owned(),
            application_revision: 2,
            group_id: Some("grp_1".to_owned()),
            group_revision: Some(3),
            profile_id: "0123456789abcdef0123456789abcdef".to_owned(),
            profile_revision: 4,
            identity_review_digest: "id".to_owned(),
            instance_fingerprint: "inst".to_owned(),
            expanded_argv_digest: "argv".to_owned(),
            invocation_kind: InvocationKind::DirectElf,
            real_executable_path: PathBuf::from("/usr/bin/true"),
            real_executable_stamp: dummy_stamp(uid),
            bridge_generation: "bridge-1".to_owned(),
            bridge_digest: "bd".to_owned(),
            egress_ifname: "rp_sel".to_owned(),
            challenge_nonce_hex: "bb".repeat(32),
            proof_tag_hex: "cc".repeat(32),
        };
        save_launch_admission(&state, &record, uid).unwrap();
        load_and_verify_launch_admission(&state, record.route_spec.key, &record, uid).unwrap();

        let mut mismatch = record.clone();
        mismatch.application_revision = 99;
        assert!(
            load_and_verify_launch_admission(&state, record.route_spec.key, &mismatch, uid)
                .is_err()
        );

        let file_path = state.join("launch-admissions/1-1.json");
        let original = fs::read(&file_path).unwrap();

        // Tamper JSON bytes.
        let mut parsed: serde_json::Value = serde_json::from_slice(&original).unwrap();
        parsed["record"]["daemon_pid"] = serde_json::json!(999);
        fs::write(&file_path, serde_json::to_vec(&parsed).unwrap()).unwrap();
        assert!(
            load_and_verify_launch_admission(&state, record.route_spec.key, &record, uid).is_err()
        );
        fs::write(&file_path, &original).unwrap();

        // Unsafe mode 0o644 rejected.
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            load_and_verify_launch_admission(&state, record.route_spec.key, &record, uid).is_err()
        );
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();

        // Hardlink rejected.
        let hard = state.join("launch-admissions/hard.json");
        fs::hard_link(&file_path, &hard).unwrap();
        assert!(
            load_and_verify_launch_admission(&state, record.route_spec.key, &record, uid).is_err()
        );
        fs::remove_file(&hard).unwrap();

        // Symlink rejected.
        fs::remove_file(&file_path).unwrap();
        let dec = state.join("launch-admissions/decoy.json");
        fs::write(&dec, &original).unwrap();
        fs::set_permissions(&dec, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&dec, &file_path).unwrap();
        assert!(
            load_and_verify_launch_admission(&state, record.route_spec.key, &record, uid).is_err()
        );
    }

    #[test]
    fn unauthorized_open_guard_refuses_without_writes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let state = root.join("state");
        let app_data = root.join("data");
        let runtime = root.join("runtime");
        for d in [&state, &app_data, &runtime] {
            fs::create_dir(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let lock_fd = open(
            runtime.join("daemon.lock"),
            OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .unwrap();
        let lock_file = File::from(lock_fd);
        rustix::fs::flock(
            &lock_file,
            rustix::fs::FlockOperation::NonBlockingLockExclusive,
        )
        .unwrap();
        let lock_meta = lock_file.metadata().unwrap();

        let euid = rustix::process::geteuid().as_raw();
        let effective = if euid == 0 { Some(1000) } else { None };
        let fixture = euid == 0;
        let allowed_uid = effective.unwrap_or(euid);

        let handle = DaemonIncarnationHandle::publish_for_current_process(
            &runtime,
            (
                std::os::unix::fs::MetadataExt::dev(&lock_meta),
                std::os::unix::fs::MetadataExt::ino(&lock_meta),
            ),
            effective,
        )
        .unwrap();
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
        let config = AnchoredLaunchConfigDto {
            state_dir: state.clone(),
            app_data_dir: app_data,
            daemon_runtime_dir: runtime,
            gate_binary: self_exe,
            allowed_uid,
            slot: 1,
            starting_generation: 1,
            bridge: ProviderBridgeBindingDto {
                profile_id: ProfileId::parse("0123456789abcdef0123456789abcdef")
                    .unwrap()
                    .as_str()
                    .to_owned(),
                profile_revision: 1,
                engine_id: EngineId::Native,
                bridge_generation: "b-1".to_owned(),
                route_plan: valid_plan_dto(),
                proxy_overlay: None,
            },
        };

        assert!(
            open_anchored_launch_guard(
                config.clone(),
                verifier.clone(),
                Arc::new(DummySigner),
                Arc::new(DummyAttestor),
                Arc::new(DummyPreparer),
            )
            .is_err()
        );
        assert!(
            open_anchored_launch_guard_fixture(
                config,
                verifier,
                Arc::new(DummySigner),
                Arc::new(DummyAttestor),
                Arc::new(DummyPreparer),
            )
            .is_err()
        );
        assert!(!state.join("provisioning").exists());
        assert!(!state.join("ownership.json").exists());
        assert!(!state.join("launch-admissions").exists());
    }

    #[test]
    #[ignore = "internal child daemon fixture invoked by actual_confined_reviewed_app_launch_daemon_incarnation_and_revocation"]
    fn qa_daemon_child() {
        use roxiproxy_core::providers::models::sign_daemon_admission;
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::fs::MetadataExt;

        let Ok(runtime_str) = std::env::var("ROXI_QA_DAEMON_RUNTIME") else {
            return;
        };
        let uid: u32 = std::env::var("ROXI_QA_DAEMON_UID")
            .unwrap()
            .parse()
            .unwrap();
        let runtime = PathBuf::from(runtime_str).canonicalize().unwrap();
        let lock_fd = open(
            runtime.join("daemon.lock"),
            OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .unwrap();
        let lock_file = File::from(lock_fd);
        rustix::fs::flock(
            &lock_file,
            rustix::fs::FlockOperation::NonBlockingLockExclusive,
        )
        .unwrap();
        let lock_meta = lock_file.metadata().unwrap();

        let handle = DaemonIncarnationHandle::publish_for_current_process(
            &runtime,
            (lock_meta.dev(), lock_meta.ino()),
            Some(uid),
        )
        .unwrap();

        {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "READY {}", hex::encode(handle.secret().as_bytes())).unwrap();
            stdout.flush().unwrap();
        }

        #[derive(serde::Deserialize)]
        struct ChallengeMsg {
            nonce_hex: String,
            slot: u64,
            generation: u64,
            application_id: String,
            application_revision: u64,
            group_id: Option<String>,
            group_revision: Option<u64>,
            profile_id: String,
            profile_revision: u64,
            identity_review_digest: String,
            instance_fingerprint: String,
            expanded_argv_digest: String,
            real_executable_path: PathBuf,
            real_executable_stamp: FileIdentityStamp,
            bridge_digest: String,
        }

        let stdin = std::io::stdin();
        for line in BufReader::new(stdin.lock()).lines() {
            let line = line.unwrap();
            if line.trim().is_empty() {
                continue;
            }
            let msg: ChallengeMsg = serde_json::from_str(&line).unwrap();
            let mut nonce = [0u8; 32];
            hex::decode_to_slice(&msg.nonce_hex, &mut nonce).unwrap();
            let challenge = DaemonIncarnationChallenge {
                nonce,
                slot: msg.slot,
                generation: msg.generation,
            };
            let transcript = DaemonAdmissionTranscript {
                boot_id: handle.metadata().boot_id,
                slot: msg.slot,
                generation: msg.generation,
                application_id: msg.application_id,
                application_revision: msg.application_revision,
                group_id: msg.group_id,
                group_revision: msg.group_revision,
                profile_id: msg.profile_id,
                profile_revision: msg.profile_revision,
                identity_review_digest: msg.identity_review_digest,
                instance_fingerprint: msg.instance_fingerprint,
                expanded_argv_digest: msg.expanded_argv_digest,
                real_executable_path: msg.real_executable_path,
                real_executable_stamp: msg.real_executable_stamp,
                bridge_digest: msg.bridge_digest,
            };
            let proof = sign_daemon_admission(
                handle.secret(),
                handle.metadata().incarnation_id,
                &challenge,
                &transcript,
            )
            .unwrap();
            let mut stdout = std::io::stdout().lock();
            writeln!(
                stdout,
                "{}:{}",
                hex::encode(proof.incarnation_id),
                hex::encode(proof.tag)
            )
            .unwrap();
            stdout.flush().unwrap();
        }
    }

    #[test]
    #[ignore = "requires mapped user/net/mount namespaces, delegated cgroup v2, and ROXI_QA_CONFINED_GATE_BIN"]
    fn actual_confined_reviewed_app_launch_daemon_incarnation_and_revocation() {
        use super::super::reconcile_and_release_anchored_route_fixture;
        use crate::{
            adapters::{
                anchored_launch_guard::load_and_verify_launch_admission,
                host_attestation::{identity, mapped_parent_uid, ns_identity},
                provision_ledger::ProvisionLedger,
                provisioned_namespace::scope_empty,
            },
            dto::AnchoredLaunchConfigDto,
            models::ProvisionPhase,
        };
        use ring::digest::digest as sha256_digest;
        use roxiproxy_core::{
            paths::{AppPaths, XdgEnvironment},
            providers::{
                actions::{
                    execute_guarded_launch_with_guard_and_roots,
                    inspect_application_identity_from_roots, install_managed_launcher_with_roots,
                    preview_managed_launcher_with_roots, set_application_env_override,
                    set_application_policy,
                },
                contracts::ProfileRepository,
                dto::{
                    GuardedLaunchRequest, InstallManagedLauncherInput,
                    SetApplicationEnvOverrideInput,
                },
                errors::ProviderError,
                models::{
                    ApplicationCompatibility, ApplicationId, ApplicationMode, ApplicationPolicy,
                    DaemonIncarnationProof, EnvOperationKind, GuardReleaseReason, ProfileSpec,
                    Protocol, ScopeAttributionStrength, Security, SingleInstanceLaunchPolicy,
                    Transport, read_verified_incarnation_metadata,
                },
                repositories::SqliteProfiles,
            },
        };
        use rustix::{
            fd::AsRawFd,
            process::{Pid, Signal, kill_process},
        };
        use std::{
            io::{BufRead, BufReader, Write},
            process::{Child, ChildStdin, ChildStdout, Stdio},
            sync::{
                Arc, Mutex,
                atomic::{AtomicBool, Ordering},
            },
            thread,
            time::{Duration, Instant},
        };
        use zeroize::Zeroizing;

        struct ChildGuard {
            child: Child,
        }
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }

        const PEER_SCRIPT: &str = r#"
import os, selectors, socket, sys

tag, stat_path = sys.argv[1], sys.argv[2]
bind_ips = sys.argv[3:]
sel = selectors.DefaultSelector()
count = 0

def bump():
    global count
    count += 1
    tmp = stat_path + ".tmp"
    with open(tmp, "w") as f:
        f.write(str(count))
    os.replace(tmp, stat_path)

with open(stat_path, "w") as f:
    f.write("0")

sockets = []
for ip_str in bind_ips:
    fam = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s = socket.socket(fam, kind)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ip_str, 4100))
        if kind == socket.SOCK_STREAM:
            s.listen(16)
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ, (fam, kind))
        sockets.append(s)

sys.stdout.write("READY\n")
sys.stdout.flush()

while True:
    for key, _ in sel.select(timeout=0.5):
        fam, kind = key.data
        if kind == socket.SOCK_STREAM:
            try:
                conn, _ = key.fileobj.accept()
            except OSError:
                continue
            with conn:
                conn.settimeout(0.5)
                try:
                    data = conn.recv(256)
                except OSError:
                    data = b""
                if data:
                    bump()
                    proto = "tcp6" if fam == socket.AF_INET6 else "tcp4"
                    try:
                        conn.sendall(f"{tag}:{proto}".encode())
                    except OSError:
                        pass
        else:
            try:
                data, peer = key.fileobj.recvfrom(256)
            except OSError:
                continue
            if data:
                bump()
                proto = "udp6" if fam == socket.AF_INET6 else "udp4"
                try:
                    key.fileobj.sendto(f"{tag}:{proto}".encode(), peer)
                except OSError:
                    pass
"#;

        fn confined_probe_python(report_path: &Path) -> String {
            format!(
                r#"import json, os, socket, sys, time
status = {{}}
with open('/proc/self/status') as sf:
    for line in sf:
        if ':' in line:
            k, v = line.split(':', 1)
            status[k.strip()] = v.strip()

def probe(fam_num, proto, host):
    fam = socket.AF_INET6 if fam_num == 6 else socket.AF_INET
    kind = socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM
    with socket.socket(fam, kind) as s:
        s.settimeout(0.35)
        try:
            if kind == socket.SOCK_STREAM:
                s.connect((host, 4100))
                s.sendall(b'probe')
                return s.recv(128).decode()
            else:
                s.sendto(b'probe', (host, 4100))
                data, _ = s.recvfrom(128)
                return data.decode()
        except Exception:
            return 'blocked'

selected = [
    probe(4, 'tcp', '198.18.100.2'),
    probe(6, 'tcp', 'fd00:100::2'),
    probe(4, 'udp', '198.18.100.2'),
    probe(6, 'udp', 'fd00:100::2'),
]
direct = [
    probe(4, 'tcp', '198.18.200.2'),
    probe(6, 'tcp', 'fd00:200::2'),
    probe(4, 'udp', '198.18.200.2'),
    probe(6, 'udp', 'fd00:200::2'),
]
report = {{
    'argv': sys.argv[1:],
    'env': dict(os.environ),
    'no_new_privs': status.get('NoNewPrivs'),
    'cap_eff': int(status.get('CapEff', 'ff'), 16),
    'cap_prm': int(status.get('CapPrm', 'ff'), 16),
    'cap_bnd': int(status.get('CapBnd', 'ff'), 16),
    'cap_inh': int(status.get('CapInh', 'ff'), 16),
    'cap_amb': int(status.get('CapAmb', 'ff'), 16),
    'selected': selected,
    'direct': direct,
}}
tmp = {report:?} + '.tmp'
with open(tmp, 'w') as f:
    json.dump(report, f)
os.replace(tmp, {report:?})
time.sleep(30)
"#,
                report = report_path.to_string_lossy().as_ref()
            )
        }

        fn peer_ip(pid: u32, args: &[&str]) {
            let pid_s = pid.to_string();
            let mut full = vec!["-t", pid_s.as_str(), "-n", "/usr/bin/ip"];
            full.extend_from_slice(args);
            let out = Command::new("/usr/bin/nsenter")
                .args(&full)
                .env_clear()
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "peer_ip {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn net_fd_cmd(network_fd: &File, program: &str, args: &[&str]) {
            let target = format!(
                "--net=/proc/{}/fd/{}",
                std::process::id(),
                network_fd.as_raw_fd()
            );
            let out = Command::new("/usr/bin/nsenter")
                .args([target.as_str(), "--", program])
                .args(args)
                .env_clear()
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "net_fd_cmd {:?} {:?} failed: {}",
                program,
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn spawn_peer(
            tag: &str,
            stat_path: &Path,
            bind_ips: &[&str],
            outer_net: (u64, u64),
        ) -> (ChildGuard, u32) {
            let mut child = Command::new("/usr/bin/setpriv")
                .args([
                    "--pdeathsig",
                    "KILL",
                    "/usr/bin/unshare",
                    "--net",
                    "/usr/bin/bash",
                    "-euc",
                    "IFS= read -r _; exec \"$@\"",
                    "roxiproxy-qa-peer",
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    PEER_SCRIPT,
                    tag,
                    stat_path.to_str().unwrap(),
                ])
                .args(bind_ips)
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let pid = child.id();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                assert!(Instant::now() < deadline, "peer netns timeout");
                if child.try_wait().unwrap().is_some() {
                    panic!("peer exited before gate");
                }
                if let Ok(ns) = ns_identity(Path::new(&format!("/proc/{pid}/ns/net")))
                    && ns != outer_net
                {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let pid_s = pid.to_string();
            assert!(
                Command::new("/usr/bin/nsenter")
                    .args([
                        "-t",
                        &pid_s,
                        "-n",
                        "/usr/bin/bash",
                        "-c",
                        "echo 0 > /proc/sys/net/ipv6/conf/default/accept_dad && echo 0 > /proc/sys/net/ipv6/conf/all/accept_dad && echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter && echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter",
                    ])
                    .env_clear()
                    .status()
                    .unwrap()
                    .success()
            );
            peer_ip(pid, &["link", "set", "lo", "up"]);
            for v4 in bind_ips.iter().filter(|ip| !ip.contains(':')) {
                peer_ip(pid, &["addr", "add", &format!("{v4}/32"), "dev", "lo"]);
            }
            for v6 in bind_ips.iter().filter(|ip| ip.contains(':')) {
                peer_ip(
                    pid,
                    &[
                        "-6",
                        "addr",
                        "add",
                        &format!("{v6}/128"),
                        "dev",
                        "lo",
                        "nodad",
                    ],
                );
            }
            child.stdin.take().unwrap().write_all(b"GO\n").unwrap();
            let mut line = String::new();
            BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line.trim(), "READY");
            (ChildGuard { child }, pid)
        }

        struct DualVethPreparer {
            sel_pid: u32,
            dir_pid: u32,
        }
        impl NamespaceBridgePreparer for DualVethPreparer {
            fn prepare_namespace_bridge(
                &self,
                key: RouteKey,
                network_fd: &File,
                _binding: &ProviderBridgeBinding,
            ) -> Result<(), BackendError> {
                net_fd_cmd(
                    network_fd,
                    "/usr/bin/bash",
                    &[
                        "-c",
                        "echo 0 > /proc/sys/net/ipv6/conf/default/accept_dad && echo 0 > /proc/sys/net/ipv6/conf/all/accept_dad && echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter && echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter",
                    ],
                );
                net_fd_cmd(network_fd, "/usr/bin/ip", &["link", "set", "lo", "up"]);
                net_fd_cmd(
                    network_fd,
                    "/usr/bin/ip",
                    &["addr", "add", "198.18.100.1/32", "dev", "lo"],
                );
                net_fd_cmd(
                    network_fd,
                    "/usr/bin/ip",
                    &["-6", "addr", "add", "fd00:100::1/128", "dev", "lo", "nodad"],
                );

                let ps_if = format!("ps{}", key.generation);
                let pd_if = format!("pd{}", key.generation);
                let sel_s = self.sel_pid.to_string();
                let dir_s = self.dir_pid.to_string();

                net_fd_cmd(
                    network_fd,
                    "/usr/bin/ip",
                    &[
                        "link", "add", "rp_sel", "type", "veth", "peer", "name", &ps_if,
                    ],
                );
                net_fd_cmd(
                    network_fd,
                    "/usr/bin/ip",
                    &["link", "set", &ps_if, "netns", &sel_s],
                );
                net_fd_cmd(network_fd, "/usr/bin/ip", &["link", "set", "rp_sel", "up"]);
                net_fd_cmd(
                    network_fd,
                    "/usr/bin/ip",
                    &["addr", "add", "198.18.11.1/24", "dev", "rp_sel"],
                );
                net_fd_cmd(
                    network_fd,
                    "/usr/bin/ip",
                    &[
                        "-6",
                        "addr",
                        "add",
                        "fd00:11::1/64",
                        "dev",
                        "rp_sel",
                        "nodad",
                    ],
                );

                peer_ip(self.sel_pid, &["link", "set", &ps_if, "up"]);
                peer_ip(
                    self.sel_pid,
                    &["addr", "add", "198.18.11.2/24", "dev", &ps_if],
                );
                peer_ip(
                    self.sel_pid,
                    &["-6", "addr", "add", "fd00:11::2/64", "dev", &ps_if, "nodad"],
                );
                peer_ip(
                    self.sel_pid,
                    &[
                        "-4",
                        "route",
                        "replace",
                        "198.18.100.1/32",
                        "via",
                        "198.18.11.1",
                        "dev",
                        &ps_if,
                    ],
                );
                peer_ip(
                    self.sel_pid,
                    &[
                        "-6",
                        "route",
                        "replace",
                        "fd00:100::1/128",
                        "via",
                        "fd00:11::1",
                        "dev",
                        &ps_if,
                    ],
                );

                net_fd_cmd(
                    network_fd,
                    "/usr/bin/ip",
                    &[
                        "link", "add", "rp_dir", "type", "veth", "peer", "name", &pd_if,
                    ],
                );
                net_fd_cmd(
                    network_fd,
                    "/usr/bin/ip",
                    &["link", "set", &pd_if, "netns", &dir_s],
                );
                net_fd_cmd(network_fd, "/usr/bin/ip", &["link", "set", "rp_dir", "up"]);
                net_fd_cmd(
                    network_fd,
                    "/usr/bin/ip",
                    &["addr", "add", "198.18.12.1/24", "dev", "rp_dir"],
                );
                net_fd_cmd(
                    network_fd,
                    "/usr/bin/ip",
                    &[
                        "-6",
                        "addr",
                        "add",
                        "fd00:12::1/64",
                        "dev",
                        "rp_dir",
                        "nodad",
                    ],
                );

                peer_ip(self.dir_pid, &["link", "set", &pd_if, "up"]);
                peer_ip(
                    self.dir_pid,
                    &["addr", "add", "198.18.12.2/24", "dev", &pd_if],
                );
                peer_ip(
                    self.dir_pid,
                    &["-6", "addr", "add", "fd00:12::2/64", "dev", &pd_if, "nodad"],
                );
                peer_ip(
                    self.dir_pid,
                    &[
                        "-4",
                        "route",
                        "replace",
                        "198.18.100.1/32",
                        "via",
                        "198.18.12.1",
                        "dev",
                        &pd_if,
                    ],
                );
                peer_ip(
                    self.dir_pid,
                    &[
                        "-6",
                        "route",
                        "replace",
                        "fd00:100::1/128",
                        "via",
                        "fd00:12::1",
                        "dev",
                        &pd_if,
                    ],
                );

                // Adversarial main table defaulting all destinations out rp_dir.
                for dst4 in ["198.18.100.2/32", "198.18.200.2/32"] {
                    net_fd_cmd(
                        network_fd,
                        "/usr/bin/ip",
                        &[
                            "-4",
                            "route",
                            "add",
                            dst4,
                            "via",
                            "198.18.12.2",
                            "dev",
                            "rp_dir",
                            "src",
                            "198.18.100.1",
                        ],
                    );
                }
                for dst6 in ["fd00:100::2/128", "fd00:200::2/128"] {
                    net_fd_cmd(
                        network_fd,
                        "/usr/bin/ip",
                        &[
                            "-6",
                            "route",
                            "add",
                            dst6,
                            "via",
                            "fd00:12::2",
                            "dev",
                            "rp_dir",
                            "src",
                            "fd00:100::1",
                        ],
                    );
                }
                Ok(())
            }
        }

        struct ToggleBridgeAttestor {
            ready: Arc<AtomicBool>,
        }
        impl ProviderBridgeAttestor for ToggleBridgeAttestor {
            fn verify_bridge_ready(
                &self,
                _request: &ScopeGuardStartRequest,
                binding: &ProviderBridgeBinding,
            ) -> Result<BridgeAttestationReceipt, BackendError> {
                if !self.ready.load(Ordering::SeqCst) {
                    return Err(BackendError);
                }
                Ok(BridgeAttestationReceipt {
                    profile_id: binding.profile_id.as_str().to_owned(),
                    profile_revision: binding.profile_revision,
                    bridge_generation: binding.bridge_generation.clone(),
                    bridge_digest: binding.digest()?,
                })
            }
        }

        struct SpawnedDaemon {
            child: Child,
            stdin: Option<ChildStdin>,
            stdout: Option<BufReader<ChildStdout>>,
            metadata: roxiproxy_core::providers::models::DaemonIncarnationMetadata,
            secret: DaemonIncarnationSecret,
        }
        impl SpawnedDaemon {
            fn spawn(runtime_dir: &Path, uid: u32) -> Self {
                let exe = std::env::current_exe().unwrap();
                let mut child = Command::new(exe)
                    .args([
                        "--exact",
                        "actions::confined_launch::tests::qa_daemon_child",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env_clear()
                    .env("ROXI_QA_DAEMON_RUNTIME", runtime_dir)
                    .env("ROXI_QA_DAEMON_UID", uid.to_string())
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .unwrap();
                let stdin = child.stdin.take().unwrap();
                let mut stdout = BufReader::new(child.stdout.take().unwrap());
                let mut guard = SpawnedDaemon {
                    child,
                    stdin: Some(stdin),
                    stdout: None,
                    metadata: roxiproxy_core::providers::models::DaemonIncarnationMetadata {
                        schema_version: 1,
                        boot_id: [1; 16],
                        uid: 1,
                        pid: 1,
                        start_ticks: 1,
                        incarnation_id: [1; 32],
                        executable_path: PathBuf::from("/"),
                        executable_stamp: dummy_stamp(0),
                        lock_device: 0,
                        lock_inode: 1,
                        user_ns: (0, 1),
                        net_ns: (0, 1),
                    },
                    secret: DaemonIncarnationSecret::from_bytes([1; 32]).unwrap(),
                };
                let mut line = String::new();
                loop {
                    line.clear();
                    let read = stdout.read_line(&mut line).unwrap();
                    assert!(read > 0, "qa_daemon_child exited prematurely");
                    if let Some(hex_secret) = line.trim().strip_prefix("READY ") {
                        let mut raw_secret = Zeroizing::new([0u8; 32]);
                        hex::decode_to_slice(hex_secret, raw_secret.as_mut()).unwrap();
                        guard.secret = DaemonIncarnationSecret::from_bytes(*raw_secret).unwrap();
                        guard.metadata =
                            read_verified_incarnation_metadata(runtime_dir, 0).unwrap();
                        assert_eq!(guard.metadata.pid, guard.child.id());
                        guard.stdout = Some(stdout);
                        return guard;
                    }
                }
            }

            fn kill_and_reap(&mut self) {
                drop(self.stdin.take());
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
        impl Drop for SpawnedDaemon {
            fn drop(&mut self) {
                self.kill_and_reap();
            }
        }

        struct PipeSigner {
            io: Mutex<(ChildStdin, BufReader<ChildStdout>)>,
            spoof_bad_incarnation: bool,
        }
        impl DaemonIncarnationSigner for PipeSigner {
            fn sign_challenge(
                &self,
                challenge: &DaemonIncarnationChallenge,
                transcript: &DaemonAdmissionTranscript,
            ) -> Result<DaemonIncarnationProof, BackendError> {
                let msg = serde_json::json!({
                    "nonce_hex": hex::encode(challenge.nonce),
                    "slot": challenge.slot,
                    "generation": challenge.generation,
                    "application_id": transcript.application_id,
                    "application_revision": transcript.application_revision,
                    "group_id": transcript.group_id,
                    "group_revision": transcript.group_revision,
                    "profile_id": transcript.profile_id,
                    "profile_revision": transcript.profile_revision,
                    "identity_review_digest": transcript.identity_review_digest,
                    "instance_fingerprint": transcript.instance_fingerprint,
                    "expanded_argv_digest": transcript.expanded_argv_digest,
                    "real_executable_path": transcript.real_executable_path,
                    "real_executable_stamp": transcript.real_executable_stamp,
                    "bridge_digest": transcript.bridge_digest,
                });
                let mut guard = self.io.lock().map_err(|_| BackendError)?;
                writeln!(guard.0, "{}", msg).map_err(|_| BackendError)?;
                guard.0.flush().map_err(|_| BackendError)?;
                let mut reply = String::new();
                guard.1.read_line(&mut reply).map_err(|_| BackendError)?;
                let (inc_hex, tag_hex) = reply.trim().split_once(':').ok_or(BackendError)?;
                let mut incarnation_id = [0u8; 32];
                let mut tag = [0u8; 32];
                hex::decode_to_slice(inc_hex, &mut incarnation_id).map_err(|_| BackendError)?;
                hex::decode_to_slice(tag_hex, &mut tag).map_err(|_| BackendError)?;
                if self.spoof_bad_incarnation {
                    incarnation_id[0] ^= 0xff;
                }
                Ok(DaemonIncarnationProof {
                    incarnation_id,
                    challenge_nonce: challenge.nonce,
                    tag,
                })
            }
        }

        fn wait_report(path: &Path) -> serde_json::Value {
            let deadline = Instant::now() + Duration::from_secs(6);
            while !path.exists() {
                assert!(
                    Instant::now() < deadline,
                    "report {} missing",
                    path.display()
                );
                thread::sleep(Duration::from_millis(20));
            }
            serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
        }

        fn read_counter(path: &Path) -> u64 {
            fs::read_to_string(path).unwrap().trim().parse().unwrap()
        }

        fn copy_elf(src: &Path, dst: &Path) {
            fs::copy(fs::canonicalize(src).unwrap(), dst).unwrap();
            fs::set_permissions(dst, fs::Permissions::from_mode(0o700)).unwrap();
        }

        fn write_desktop(root: &Path, id: &str, exec_line: &str) {
            let p = root.join(format!("{id}.desktop"));
            let content = format!(
                "[Desktop Entry]\nType=Application\nName={id}\nExec={exec_line}\nTerminal=false\n"
            );
            fs::write(p, content).unwrap();
        }

        fn make_verifier_and_signer(
            runtime: &Path,
            daemon: &mut SpawnedDaemon,
            daemon_exe: &Path,
            uid: u32,
            secret_override: Option<[u8; 32]>,
            spoof_inc: bool,
        ) -> Result<(Arc<DaemonIncarnationVerifier>, Arc<PipeSigner>), BackendError> {
            let secret = match secret_override {
                Some(bytes) => DaemonIncarnationSecret::from_bytes(bytes).unwrap(),
                None => DaemonIncarnationSecret::from_bytes(*daemon.secret.as_bytes()).unwrap(),
            };
            let verifier = Arc::new(DaemonIncarnationVerifier::new(
                runtime,
                daemon_exe,
                daemon.metadata.clone(),
                secret,
                uid,
                true,
            )?);
            let signer = Arc::new(PipeSigner {
                io: Mutex::new((daemon.stdin.take().unwrap(), daemon.stdout.take().unwrap())),
                spoof_bad_incarnation: spoof_inc,
            });
            Ok((verifier, signer))
        }

        fn reclaim_signer_io(daemon: &mut SpawnedDaemon, signer: Arc<PipeSigner>) {
            drop(signer);
            // Note: when signer is dropped after test step, child still runs until kill_and_reap.
            let _ = &daemon;
        }

        crate::actions::native_fixture_launcher::check_fixture_context().unwrap();
        let allowed_uid = mapped_parent_uid().unwrap();
        let gate_bin = PathBuf::from(std::env::var("ROXI_QA_CONFINED_GATE_BIN").unwrap())
            .canonicalize()
            .unwrap();
        let current_exe = fs::canonicalize("/proc/self/exe").unwrap();
        let outer_net = identity(&File::open("/proc/self/ns/net").unwrap()).unwrap();

        let root_tmp = tempfile::tempdir().unwrap();
        let root = root_tmp.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

        let state_dir = root.join("state");
        let home_dir = root.join("home");
        let runtime_dir = root.join("runtime");
        let apps_dir = root.join("apps");
        let reports_dir = root.join("reports");
        let peer_dir_fs = root.join("peer");
        for d in [
            &state_dir,
            &home_dir,
            &runtime_dir,
            &apps_dir,
            &reports_dir,
            &peer_dir_fs,
        ] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let user_apps = home_dir.join(".local/share/applications");
        fs::create_dir_all(&user_apps).unwrap();
        fs::set_permissions(&user_apps, fs::Permissions::from_mode(0o700)).unwrap();

        let paths = AppPaths::from_environment(XdgEnvironment {
            home: Some(home_dir.clone()),
            ..Default::default()
        })
        .unwrap();

        let mut store = SqliteProfiles::open(paths.data_dir()).unwrap();
        let profile = store
            .create(
                &ProfileSpec {
                    label: "QA Selected Native".into(),
                    engine: EngineId::Native,
                    protocol: Protocol::Socks5,
                    host: "127.0.0.1".into(),
                    port: 49152,
                    transport: Transport::Tcp,
                    security: Security::None,
                },
                None,
            )
            .unwrap();
        assert_eq!(store.initialize_groups().unwrap(), 2);
        assert_eq!(store.initialize_subscriptions().unwrap(), 3);
        assert_eq!(store.initialize_subscription_history().unwrap(), 4);
        assert_eq!(store.initialize_refresh_policy().unwrap(), 5);
        assert_eq!(store.initialize_detached_references().unwrap(), 6);
        assert_eq!(store.initialize_probe_history().unwrap(), 7);
        assert_eq!(store.initialize_session_probe_history().unwrap(), 8);
        assert_eq!(store.initialize_applications().unwrap(), 9);
        assert_eq!(store.initialize_application_environment().unwrap(), 10);

        let py_interp = apps_dir.join("py3-interp");
        copy_elf(Path::new("/usr/bin/python3.14"), &py_interp);
        let py_script = apps_dir.join("qa_app.py");
        let py_report_1 = reports_dir.join("s1.json");
        let py_body = format!(
            "#!{}\n{}",
            py_interp.display(),
            confined_probe_python(&py_report_1)
        );
        fs::write(&py_script, &py_body).unwrap();
        fs::set_permissions(&py_script, fs::Permissions::from_mode(0o700)).unwrap();

        let py_desktop_name = "org.roxi.qa_py.desktop";
        let py_app_id = "desktop:org.roxi.qa_py.desktop";
        let py_id = ApplicationId::parse(py_app_id).unwrap();
        write_desktop(
            &user_apps,
            "org.roxi.qa_py",
            &format!("{} %u", py_script.display()),
        );
        let py_desktop_path = user_apps.join(py_desktop_name);
        store
            .add_application(
                &py_id,
                "desktop",
                Some(py_desktop_path.to_str().unwrap()),
                Some(py_script.to_str().unwrap()),
            )
            .unwrap();
        drop(store);

        let policy = ApplicationPolicy {
            mode: ApplicationMode::ApplicationProxy,
            profile_id: Some(profile.id.clone()),
            profile_revision: Some(profile.revision),
            compatibility: ApplicationCompatibility::Auto,
        };
        set_application_policy(&paths, py_app_id, 1, policy.clone(), true).unwrap();
        set_application_env_override(
            &paths,
            SetApplicationEnvOverrideInput {
                application_id: py_app_id.into(),
                revision: 2,
                variable: "MY_APP_SECRET".into(),
                operation: EnvOperationKind::Set,
                value: Some(Zeroizing::new("custom-secret-val".into())),
            },
            true,
        )
        .unwrap();
        set_application_env_override(
            &paths,
            SetApplicationEnvOverrideInput {
                application_id: py_app_id.into(),
                revision: 3,
                variable: "CODEX_CLI_PATH".into(),
                operation: EnvOperationKind::Unset,
                value: None,
            },
            true,
        )
        .unwrap();

        let preview = preview_managed_launcher_with_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            py_app_id,
            None,
        )
        .unwrap();
        assert!(preview.installable);
        let manifest = preview.policy_manifest.clone().unwrap();
        install_managed_launcher_with_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            &InstallManagedLauncherInput {
                application_id: py_app_id.into(),
                expected_application_revision: manifest.application_revision,
                expected_identity_digest: manifest.identity_review_digest.clone(),
                expected_manifest_sha256: manifest.manifest_sha256.clone(),
                consent: true,
            },
            None,
        )
        .unwrap();

        let sel_stat = peer_dir_fs.join("sel.count");
        let dir_stat = peer_dir_fs.join("dir.count");
        let (_sel_guard, sel_pid) = spawn_peer(
            "SELECTED",
            &sel_stat,
            &["198.18.100.2", "fd00:100::2"],
            outer_net,
        );
        let (_dir_guard, dir_pid) = spawn_peer(
            "DIRECT_LEAK",
            &dir_stat,
            &["198.18.100.2", "198.18.200.2", "fd00:100::2", "fd00:200::2"],
            outer_net,
        );
        let preparer = Arc::new(DualVethPreparer { sel_pid, dir_pid });
        let bridge_ready = Arc::new(AtomicBool::new(true));
        let attestor = Arc::new(ToggleBridgeAttestor {
            ready: bridge_ready.clone(),
        });

        let bridge_dto = ProviderBridgeBindingDto {
            profile_id: profile.id.as_str().to_owned(),
            profile_revision: profile.revision,
            engine_id: EngineId::Native,
            bridge_generation: "bridge-gen-1".to_owned(),
            route_plan: valid_plan_dto(),
            proxy_overlay: Some(ProxyOverlaySpec {
                scheme: ProxyOverlayScheme::Socks5h,
                loopback_port: Some(49152),
                no_proxy: Some("localhost,127.0.0.1".into()),
                apply_chromium_flags: false,
                disable_quic: false,
                explicit_direct_flag: false,
            }),
        };

        // --- Scenario 1: Full confined InterpreterWithPayload flow, dual-stack probes, private env, verify_active, release ---
        let mut daemon1 = SpawnedDaemon::spawn(&runtime_dir, allowed_uid);
        let (verifier1, signer1) = make_verifier_and_signer(
            &runtime_dir,
            &mut daemon1,
            &current_exe,
            allowed_uid,
            None,
            false,
        )
        .unwrap();
        let config1 = AnchoredLaunchConfigDto {
            state_dir: state_dir.clone(),
            app_data_dir: paths.data_dir().to_path_buf(),
            daemon_runtime_dir: runtime_dir.clone(),
            gate_binary: gate_bin.clone(),
            allowed_uid,
            slot: 1,
            starting_generation: 1,
            bridge: bridge_dto.clone(),
        };
        let guard1 = open_anchored_launch_guard_fixture(
            config1,
            verifier1.clone(),
            signer1.clone(),
            attestor.clone(),
            preparer.clone(),
        )
        .unwrap();

        let mut session_env = BTreeMap::new();
        session_env.insert("DISPLAY".into(), ":0".into());
        session_env.insert("CODEX_CLI_PATH".into(), "/should/not/leak".into());

        let launch_req_1 = GuardedLaunchRequest {
            application_id: py_app_id.into(),
            expected_application_revision: manifest.application_revision,
            expected_identity_digest: manifest.identity_review_digest.clone(),
            single_instance_policy: SingleInstanceLaunchPolicy::RefuseIfRunning,
            explicit_direct_confirmed: false,
            launch_targets: vec!["https://roxi.test/app?x=1".into()],
            consent: true,
        };
        let session1 = execute_guarded_launch_with_guard_and_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            None,
            &launch_req_1,
            &session_env,
            &guard1,
        )
        .unwrap();
        assert!(!session1.receipt().direct_fallback);
        assert!(!session1.receipt().global_environment_mutated);
        assert_eq!(session1.receipt().field_codes_preserved, vec!["%u"]);
        assert_eq!(
            session1.receipt().scope_attribution.attribution_strength,
            ScopeAttributionStrength::OwnedCgroupV2
        );
        assert_eq!(
            session1.receipt().scope_attribution.root_pid,
            Some(session1.receipt().pid)
        );

        let r1 = wait_report(&py_report_1);
        assert_eq!(r1["argv"], serde_json::json!(["https://roxi.test/app?x=1"]));
        assert_eq!(r1["no_new_privs"], serde_json::json!("1"));
        assert_eq!(r1["cap_eff"], serde_json::json!(0));
        assert_eq!(r1["cap_prm"], serde_json::json!(0));
        assert_eq!(r1["cap_bnd"], serde_json::json!(0));
        assert_eq!(r1["cap_inh"], serde_json::json!(0));
        assert_eq!(r1["cap_amb"], serde_json::json!(0));
        assert_eq!(
            r1["env"]["ALL_PROXY"],
            serde_json::json!("socks5h://127.0.0.1:49152")
        );
        assert_eq!(
            r1["env"]["MY_APP_SECRET"],
            serde_json::json!("custom-secret-val")
        );
        assert!(r1["env"].get("CODEX_CLI_PATH").is_none());
        assert_eq!(
            r1["selected"],
            serde_json::json!([
                "SELECTED:tcp4",
                "SELECTED:tcp6",
                "SELECTED:udp4",
                "SELECTED:udp6"
            ])
        );
        assert_eq!(
            r1["direct"],
            serde_json::json!(["blocked", "blocked", "blocked", "blocked"])
        );
        assert!(read_counter(&sel_stat) >= 4);
        assert_eq!(read_counter(&dir_stat), 0);

        let adm1_path = state_dir.join("launch-admissions/1-1.json");
        assert!(adm1_path.exists());
        let secret1_hex = hex::encode(daemon1.secret.as_bytes());
        assert!(
            !fs::read_to_string(&adm1_path)
                .unwrap()
                .contains(&secret1_hex)
        );

        session1.verify_active(&guard1).unwrap();
        session1
            .terminate_and_release(&guard1, GuardReleaseReason::ProcessExited)
            .unwrap();
        assert!(!adm1_path.exists());
        assert_eq!(read_counter(&dir_stat), 0);
        {
            let ledger = ProvisionLedger::open(&state_dir).unwrap();
            ledger.require_clear().unwrap();
            assert_eq!(
                ledger
                    .find(RouteKey {
                        slot: 1,
                        generation: 1
                    })
                    .unwrap()
                    .unwrap()
                    .phase,
                ProvisionPhase::Released
            );
        }
        reclaim_signer_io(&mut daemon1, signer1);
        daemon1.kill_and_reap();
        drop(guard1);

        // --- Scenario 2: Spoofed same-UID refusals & mid-session daemon SIGKILL + restart ---
        let mut daemon_spoof = SpawnedDaemon::spawn(&runtime_dir, allowed_uid);
        assert!(
            make_verifier_and_signer(
                &runtime_dir,
                &mut daemon_spoof,
                Path::new("/usr/bin/sleep"),
                allowed_uid,
                None,
                false,
            )
            .is_err()
        );
        let (bad_sec_verifier, bad_sec_signer) = make_verifier_and_signer(
            &runtime_dir,
            &mut daemon_spoof,
            &current_exe,
            allowed_uid,
            Some([0x42; 32]),
            false,
        )
        .unwrap();
        let guard_bad_sec = open_anchored_launch_guard_fixture(
            AnchoredLaunchConfigDto {
                state_dir: state_dir.clone(),
                app_data_dir: paths.data_dir().to_path_buf(),
                daemon_runtime_dir: runtime_dir.clone(),
                gate_binary: gate_bin.clone(),
                allowed_uid,
                slot: 1,
                starting_generation: 2,
                bridge: bridge_dto.clone(),
            },
            bad_sec_verifier,
            bad_sec_signer.clone(),
            attestor.clone(),
            preparer.clone(),
        )
        .unwrap();
        assert!(matches!(
            execute_guarded_launch_with_guard_and_roots(
                &paths,
                std::slice::from_ref(&user_apps),
                None,
                &launch_req_1,
                &session_env,
                &guard_bad_sec,
            ),
            Err(ProviderError::Conflict)
        ));
        reclaim_signer_io(&mut daemon_spoof, bad_sec_signer);
        daemon_spoof.kill_and_reap();
        drop(guard_bad_sec);

        let mut daemon_spoof2 = SpawnedDaemon::spawn(&runtime_dir, allowed_uid);
        let (good_ver2, spoof_inc_signer) = make_verifier_and_signer(
            &runtime_dir,
            &mut daemon_spoof2,
            &current_exe,
            allowed_uid,
            None,
            true,
        )
        .unwrap();
        let guard_bad_inc = open_anchored_launch_guard_fixture(
            AnchoredLaunchConfigDto {
                state_dir: state_dir.clone(),
                app_data_dir: paths.data_dir().to_path_buf(),
                daemon_runtime_dir: runtime_dir.clone(),
                gate_binary: gate_bin.clone(),
                allowed_uid,
                slot: 1,
                starting_generation: 2,
                bridge: bridge_dto.clone(),
            },
            good_ver2,
            spoof_inc_signer.clone(),
            attestor.clone(),
            preparer.clone(),
        )
        .unwrap();
        assert!(matches!(
            execute_guarded_launch_with_guard_and_roots(
                &paths,
                std::slice::from_ref(&user_apps),
                None,
                &launch_req_1,
                &session_env,
                &guard_bad_inc,
            ),
            Err(ProviderError::Conflict)
        ));
        reclaim_signer_io(&mut daemon_spoof2, spoof_inc_signer);
        daemon_spoof2.kill_and_reap();
        drop(guard_bad_inc);
        ProvisionLedger::open(&state_dir)
            .unwrap()
            .require_clear()
            .unwrap();

        // Scenario 2b: Live daemon SIGKILL mid-session + new daemon incarnation restart.
        let _ = fs::remove_file(&py_report_1);

        let mut daemon2 = SpawnedDaemon::spawn(&runtime_dir, allowed_uid);
        let daemon2_pid = daemon2.metadata.pid;
        let (verifier2, signer2) = make_verifier_and_signer(
            &runtime_dir,
            &mut daemon2,
            &current_exe,
            allowed_uid,
            None,
            false,
        )
        .unwrap();
        let guard2 = open_anchored_launch_guard_fixture(
            AnchoredLaunchConfigDto {
                state_dir: state_dir.clone(),
                app_data_dir: paths.data_dir().to_path_buf(),
                daemon_runtime_dir: runtime_dir.clone(),
                gate_binary: gate_bin.clone(),
                allowed_uid,
                slot: 1,
                starting_generation: 2,
                bridge: bridge_dto.clone(),
            },
            verifier2,
            signer2.clone(),
            attestor.clone(),
            preparer.clone(),
        )
        .unwrap();
        let session2 = execute_guarded_launch_with_guard_and_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            None,
            &GuardedLaunchRequest {
                launch_targets: vec!["https://roxi.test/s2".into()],
                ..launch_req_1.clone()
            },
            &session_env,
            &guard2,
        )
        .unwrap();
        let r2 = wait_report(&py_report_1);
        assert_eq!(r2["argv"], serde_json::json!(["https://roxi.test/s2"]));
        session2.verify_active(&guard2).unwrap();

        // SIGKILL daemon2 directly (note incarnation.json remains orphan on disk, lock released).
        kill_process(Pid::from_raw(daemon2_pid as i32).unwrap(), Signal::KILL).unwrap();
        daemon2.kill_and_reap();
        assert!(matches!(
            session2.verify_active(&guard2),
            Err(ProviderError::Conflict)
        ));

        // Restart daemon with brand-new incarnation; stale guard2 session must STILL fail!
        let mut daemon3 = SpawnedDaemon::spawn(&runtime_dir, allowed_uid);
        assert!(matches!(
            session2.verify_active(&guard2),
            Err(ProviderError::Conflict)
        ));
        session2
            .terminate_and_release(&guard2, GuardReleaseReason::LaunchInvalidated)
            .unwrap();
        reclaim_signer_io(&mut daemon2, signer2);
        drop(guard2);

        // --- Scenario 3: Executable tamper pre-launch + bridge revocation & SQLite revision bump mid-session ---
        let tamper_script = apps_dir.join("qa_tamper.py");
        let tamper_report = reports_dir.join("tamper.json");
        fs::write(
            &tamper_script,
            format!(
                "#!{}\n{}",
                py_interp.display(),
                confined_probe_python(&tamper_report)
            ),
        )
        .unwrap();
        fs::set_permissions(&tamper_script, fs::Permissions::from_mode(0o700)).unwrap();
        let tamper_app_id = "desktop:org.roxi.qa_tamper.desktop";
        let tamper_desktop_path = user_apps.join("org.roxi.qa_tamper.desktop");
        write_desktop(
            &user_apps,
            "org.roxi.qa_tamper",
            &format!("{} %u", tamper_script.display()),
        );
        SqliteProfiles::open(paths.data_dir())
            .unwrap()
            .add_application(
                &ApplicationId::parse(tamper_app_id).unwrap(),
                "desktop",
                Some(tamper_desktop_path.to_str().unwrap()),
                Some(tamper_script.to_str().unwrap()),
            )
            .unwrap();
        set_application_policy(&paths, tamper_app_id, 1, policy.clone(), true).unwrap();
        let tamper_preview = preview_managed_launcher_with_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            tamper_app_id,
            None,
        )
        .unwrap();
        let tamper_manifest = tamper_preview.policy_manifest.unwrap();
        install_managed_launcher_with_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            &InstallManagedLauncherInput {
                application_id: tamper_app_id.into(),
                expected_application_revision: tamper_manifest.application_revision,
                expected_identity_digest: tamper_manifest.identity_review_digest.clone(),
                expected_manifest_sha256: tamper_manifest.manifest_sha256,
                consent: true,
            },
            None,
        )
        .unwrap();

        let (verifier3, signer3) = make_verifier_and_signer(
            &runtime_dir,
            &mut daemon3,
            &current_exe,
            allowed_uid,
            None,
            false,
        )
        .unwrap();
        let guard3 = open_anchored_launch_guard_fixture(
            AnchoredLaunchConfigDto {
                state_dir: state_dir.clone(),
                app_data_dir: paths.data_dir().to_path_buf(),
                daemon_runtime_dir: runtime_dir.clone(),
                gate_binary: gate_bin.clone(),
                allowed_uid,
                slot: 1,
                starting_generation: 3,
                bridge: bridge_dto.clone(),
            },
            verifier3.clone(),
            signer3.clone(),
            attestor.clone(),
            preparer.clone(),
        )
        .unwrap();

        // Scenario 3a: Mutate tamper_script after review -> refused fail-closed.
        let mut tampered_body = fs::read_to_string(&tamper_script).unwrap();
        tampered_body.push_str("# modified after review\n");
        fs::write(&tamper_script, &tampered_body).unwrap();
        assert!(matches!(
            execute_guarded_launch_with_guard_and_roots(
                &paths,
                std::slice::from_ref(&user_apps),
                None,
                &GuardedLaunchRequest {
                    application_id: tamper_app_id.into(),
                    expected_application_revision: tamper_manifest.application_revision,
                    expected_identity_digest: tamper_manifest.identity_review_digest,
                    single_instance_policy: SingleInstanceLaunchPolicy::RefuseIfRunning,
                    explicit_direct_confirmed: false,
                    launch_targets: vec!["https://roxi.test/tamper".into()],
                    consent: true,
                },
                &session_env,
                &guard3,
            ),
            Err(ProviderError::Conflict)
        ));
        assert!(!tamper_report.exists());
        ProvisionLedger::open(&state_dir)
            .unwrap()
            .require_clear()
            .unwrap();

        // Scenario 3b: Valid launch, then provider bridge revocation AND SQLite policy revision bump.
        let _ = fs::remove_file(&py_report_1);
        let session3 = execute_guarded_launch_with_guard_and_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            None,
            &GuardedLaunchRequest {
                launch_targets: vec!["https://roxi.test/s3".into()],
                ..launch_req_1
            },
            &session_env,
            &guard3,
        )
        .unwrap();
        let r3 = wait_report(&py_report_1);
        assert_eq!(r3["argv"], serde_json::json!(["https://roxi.test/s3"]));
        session3.verify_active(&guard3).unwrap();

        bridge_ready.store(false, Ordering::SeqCst);
        assert!(matches!(
            session3.verify_active(&guard3),
            Err(ProviderError::Conflict)
        ));
        bridge_ready.store(true, Ordering::SeqCst);
        session3.verify_active(&guard3).unwrap();

        SqliteProfiles::open(paths.data_dir())
            .unwrap()
            .rename_application(&py_id, manifest.application_revision, "Renamed Mid-Session")
            .unwrap();
        assert!(matches!(
            session3.verify_active(&guard3),
            Err(ProviderError::Conflict)
        ));
        session3
            .terminate_and_release(&guard3, GuardReleaseReason::LaunchInvalidated)
            .unwrap();
        drop(guard3);

        // --- Scenario 4: DirectElf via /proc/self/fd + foreign process preservation + populated-scope recovery ---
        let direct_elf = apps_dir.join("direct-worker");
        copy_elf(Path::new("/usr/bin/python3.14"), &direct_elf);
        let elf_report_4 = reports_dir.join("s4.json");
        let hex_code = hex::encode(confined_probe_python(&elf_report_4).as_bytes());
        let elf_app_id = "desktop:org.roxi.qa_elf.desktop";
        write_desktop(
            &user_apps,
            "org.roxi.qa_elf",
            &format!(
                "{} -I -c \"exec(bytes.fromhex('{}').decode())\" %u",
                direct_elf.display(),
                hex_code
            ),
        );
        let elf_desktop_path = user_apps.join("org.roxi.qa_elf.desktop");
        SqliteProfiles::open(paths.data_dir())
            .unwrap()
            .add_application(
                &ApplicationId::parse(elf_app_id).unwrap(),
                "desktop",
                Some(elf_desktop_path.to_str().unwrap()),
                Some(direct_elf.to_str().unwrap()),
            )
            .unwrap();
        set_application_policy(&paths, elf_app_id, 1, policy, true).unwrap();
        let id4 = inspect_application_identity_from_roots(
            &home_dir,
            std::slice::from_ref(&user_apps),
            elf_app_id,
            None,
        )
        .unwrap();
        assert_eq!(id4.invocation_kind, InvocationKind::DirectElf);
        assert_eq!(
            id4.real_executable.as_deref(),
            Some(direct_elf.to_string_lossy().as_ref())
        );

        let guard4 = open_anchored_launch_guard_fixture(
            AnchoredLaunchConfigDto {
                state_dir: state_dir.clone(),
                app_data_dir: paths.data_dir().to_path_buf(),
                daemon_runtime_dir: runtime_dir.clone(),
                gate_binary: gate_bin,
                allowed_uid,
                slot: 1,
                starting_generation: 4,
                bridge: bridge_dto,
            },
            verifier3,
            signer3.clone(),
            attestor,
            preparer,
        )
        .unwrap();
        let session4 = execute_guarded_launch_with_guard_and_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            None,
            &GuardedLaunchRequest {
                application_id: elf_app_id.into(),
                expected_application_revision: 2,
                expected_identity_digest: id4.review_digest,
                single_instance_policy: SingleInstanceLaunchPolicy::RefuseIfRunning,
                explicit_direct_confirmed: false,
                launch_targets: vec!["https://roxi.test/elf".into()],
                consent: true,
            },
            &session_env,
            &guard4,
        )
        .unwrap();
        let elf_pinned = ReviewedExecutable::capture_for_owner(&direct_elf, 0, None).unwrap();
        elf_pinned
            .matches_process_image(session4.receipt().pid)
            .unwrap();
        assert_eq!(
            session4.receipt().scope_attribution.attribution_strength,
            ScopeAttributionStrength::OwnedCgroupV2
        );
        let r4 = wait_report(&elf_report_4);
        assert_eq!(r4["argv"], serde_json::json!(["https://roxi.test/elf"]));
        assert_eq!(
            r4["selected"],
            serde_json::json!([
                "SELECTED:tcp4",
                "SELECTED:tcp6",
                "SELECTED:udp4",
                "SELECTED:udp6"
            ])
        );
        assert_eq!(
            r4["direct"],
            serde_json::json!(["blocked", "blocked", "blocked", "blocked"])
        );
        assert_eq!(read_counter(&dir_stat), 0);

        // Inject an unrelated foreign process directly into the active scope.
        let scope_rel = session4
            .receipt()
            .scope_attribution
            .cgroup_path
            .as_deref()
            .unwrap()
            .strip_prefix('/')
            .unwrap();
        let scope_dir = PathBuf::from("/sys/fs/cgroup").join(scope_rel);
        let mut foreign = Command::new("/usr/bin/sleep")
            .arg("30")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let foreign_pid = foreign.id();
        fs::write(scope_dir.join("cgroup.procs"), foreign_pid.to_string()).unwrap();

        let key4 = RouteKey {
            slot: 1,
            generation: session4.receipt().generation,
        };
        let adm4_path = state_dir.join(format!(
            "launch-admissions/{}-{}.json",
            key4.slot, key4.generation
        ));
        // Terminate returns Conflict because the unrelated foreign process remains in scope,
        // while withdrawing the active route to deny-only and keeping foreign alive.
        assert!(matches!(
            session4.terminate_and_release(&guard4, GuardReleaseReason::ProcessExited),
            Err(ProviderError::Conflict)
        ));
        assert!(
            foreign.try_wait().unwrap().is_none(),
            "foreign process must NEVER be killed"
        );
        assert!(adm4_path.exists());
        assert!(!scope_empty(&scope_dir).unwrap());
        drop(guard4);

        // Once foreign process exits cleanly, reconcile releases the empty scope and anchor.
        let _ = foreign.kill();
        let _ = foreign.wait();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !scope_empty(&scope_dir).unwrap() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        let rec4 =
            reconcile_and_release_anchored_route_fixture(&state_dir, allowed_uid, key4).unwrap();
        assert_eq!(rec4.released_key, Some(key4));
        assert!(!scope_dir.exists());
        assert_eq!(
            ProvisionLedger::open(&state_dir)
                .unwrap()
                .find(key4)
                .unwrap()
                .unwrap()
                .phase,
            ProvisionPhase::Released
        );
        assert_eq!(read_counter(&dir_stat), 0);

        reclaim_signer_io(&mut daemon3, signer3);
        daemon3.kill_and_reap();
        let _ = (sha256_digest, load_and_verify_launch_admission);
    }
}
