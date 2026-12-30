//! Independent kernel & cryptographic verification of the live daemon incarnation.
//! Same-UID `SO_PEERCRED` alone never authorizes scope provisioning or route grants.
use super::host_attestation::{boot_id, identity, ns_identity};
use crate::contracts::{BackendError, DaemonIncarnationSigner};
use roxiproxy_core::providers::models::{
    DaemonAdmissionTranscript, DaemonIncarnationChallenge, DaemonIncarnationMetadata,
    DaemonIncarnationProof, DaemonIncarnationSecret, ReviewedExecutable,
    read_verified_incarnation_metadata, verify_daemon_admission,
};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use std::{
    collections::HashSet,
    fmt,
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Mutex,
};

const MAX_RECORDED_NONCES: usize = 4096;

pub struct DaemonIncarnationVerifier {
    runtime_dir: PathBuf,
    expected_daemon_executable: ReviewedExecutable,
    expected_metadata: DaemonIncarnationMetadata,
    verifier_secret: DaemonIncarnationSecret,
    allowed_uid: u32,
    fixture: bool,
    used_nonces: Mutex<HashSet<[u8; 32]>>,
}

impl fmt::Debug for DaemonIncarnationVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonIncarnationVerifier")
            .field("runtime_dir", &self.runtime_dir)
            .field("expected_metadata", &self.expected_metadata)
            .field("verifier_secret", &self.verifier_secret)
            .field("allowed_uid", &self.allowed_uid)
            .field("fixture", &self.fixture)
            .finish()
    }
}

fn process_stat_alive(pid: u32) -> Result<u64, BackendError> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| BackendError)?;
    let (_, tail) = raw.rsplit_once(')').ok_or(BackendError)?;
    let mut fields = tail.split_whitespace();
    let state = fields.next().ok_or(BackendError)?;
    if matches!(state, "Z" | "X") {
        return Err(BackendError);
    }
    fields
        .nth(18)
        .ok_or(BackendError)?
        .parse()
        .map_err(|_| BackendError)
}

impl DaemonIncarnationVerifier {
    pub fn new(
        runtime_dir: &Path,
        expected_daemon_binary_path: &Path,
        expected_metadata: DaemonIncarnationMetadata,
        verifier_secret: DaemonIncarnationSecret,
        allowed_uid: u32,
        fixture: bool,
    ) -> Result<Self, BackendError> {
        if allowed_uid == 0 || allowed_uid == u32::MAX {
            return Err(BackendError);
        }
        expected_metadata.validate().map_err(|_| BackendError)?;
        if expected_metadata.uid != allowed_uid
            || expected_metadata.boot_id != boot_id()?
            || !expected_daemon_binary_path.is_absolute()
            || !runtime_dir.is_absolute()
        {
            return Err(BackendError);
        }
        let canonical_bin =
            fs::canonicalize(expected_daemon_binary_path).map_err(|_| BackendError)?;
        if canonical_bin != expected_metadata.executable_path {
            return Err(BackendError);
        }
        let expected_owner_uid = if fixture { 0 } else { allowed_uid };
        let expected_daemon_executable = ReviewedExecutable::capture_for_owner(
            expected_daemon_binary_path,
            expected_owner_uid,
            Some(&expected_metadata.executable_stamp),
        )
        .map_err(|_| BackendError)?;
        let canonical_runtime = fs::canonicalize(runtime_dir).map_err(|_| BackendError)?;
        if canonical_runtime != runtime_dir {
            return Err(BackendError);
        }

        let verifier = Self {
            runtime_dir: canonical_runtime,
            expected_daemon_executable,
            expected_metadata,
            verifier_secret,
            allowed_uid,
            fixture,
            used_nonces: Mutex::new(HashSet::new()),
        };
        verifier.verify_live_incarnation()?;
        Ok(verifier)
    }

    pub fn expected_metadata(&self) -> &DaemonIncarnationMetadata {
        &self.expected_metadata
    }

    pub fn verify_live_incarnation(&self) -> Result<(), BackendError> {
        if boot_id()? != self.expected_metadata.boot_id {
            return Err(BackendError);
        }
        let expected_owner = if self.fixture { 0 } else { self.allowed_uid };
        let published = read_verified_incarnation_metadata(&self.runtime_dir, expected_owner)
            .map_err(|_| BackendError)?;
        if published != self.expected_metadata {
            return Err(BackendError);
        }

        // Verify `daemon.lock` is the exact pinned inode and STILL exclusively flock-held by the live daemon.
        let lock_path = self.runtime_dir.join("daemon.lock");
        let lock_sym = fs::symlink_metadata(&lock_path).map_err(|_| BackendError)?;
        if !lock_sym.is_file()
            || lock_sym.nlink() != 1
            || lock_sym.uid() != expected_owner
            || lock_sym.mode() & 0o7777 != 0o600
            || (lock_sym.dev(), lock_sym.ino())
                != (
                    self.expected_metadata.lock_device,
                    self.expected_metadata.lock_inode,
                )
        {
            return Err(BackendError);
        }
        let lock_fd = open(
            &lock_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| BackendError)?;
        let lock_file = File::from(lock_fd);
        if identity(&lock_file)?
            != (
                self.expected_metadata.lock_device,
                self.expected_metadata.lock_inode,
            )
        {
            return Err(BackendError);
        }
        match flock(&lock_file, FlockOperation::NonBlockingLockExclusive) {
            Err(rustix::io::Errno::WOULDBLOCK) => {}
            Ok(()) => {
                let _ = flock(&lock_file, FlockOperation::Unlock);
                return Err(BackendError);
            }
            Err(_) => return Err(BackendError),
        }

        // Kernel process checks: exact start_ticks, non-zombie, UID match, reviewed ELF /proc/<pid>/exe,
        // and user/net namespace match.
        let pid = self.expected_metadata.pid;
        if process_stat_alive(pid)? != self.expected_metadata.start_ticks {
            return Err(BackendError);
        }
        let status = fs::read_to_string(format!("/proc/{pid}/status")).map_err(|_| BackendError)?;
        let uid_str = expected_owner.to_string();
        let observed_uids: Vec<_> = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .ok_or(BackendError)?
            .split_whitespace()
            .collect();
        if observed_uids != [uid_str.as_str(); 4] {
            return Err(BackendError);
        }
        self.expected_daemon_executable
            .matches_process_image(pid)
            .map_err(|_| BackendError)?;
        if ns_identity(Path::new(&format!("/proc/{pid}/ns/user")))?
            != self.expected_metadata.user_ns
            || ns_identity(Path::new(&format!("/proc/{pid}/ns/net")))?
                != self.expected_metadata.net_ns
        {
            return Err(BackendError);
        }

        // Fence PID reuse / file swap during inspection.
        if process_stat_alive(pid)? != self.expected_metadata.start_ticks {
            return Err(BackendError);
        }
        let post = read_verified_incarnation_metadata(&self.runtime_dir, expected_owner)
            .map_err(|_| BackendError)?;
        if post != self.expected_metadata {
            return Err(BackendError);
        }
        Ok(())
    }

    pub fn verify_challenge_proof(
        &self,
        challenge: &DaemonIncarnationChallenge,
        transcript: &DaemonAdmissionTranscript,
        proof: &DaemonIncarnationProof,
    ) -> Result<(), BackendError> {
        self.verify_live_incarnation()?;
        {
            let mut nonces = self.used_nonces.lock().map_err(|_| BackendError)?;
            if nonces.len() >= MAX_RECORDED_NONCES || !nonces.insert(challenge.nonce) {
                return Err(BackendError);
            }
        }
        verify_daemon_admission(
            &self.verifier_secret,
            self.expected_metadata.incarnation_id,
            challenge,
            transcript,
            proof,
        )
        .map_err(|_| BackendError)?;
        self.verify_live_incarnation()
    }

    pub fn authenticate_admission(
        &self,
        slot: u64,
        generation: u64,
        transcript: &DaemonAdmissionTranscript,
        signer: &dyn DaemonIncarnationSigner,
    ) -> Result<(DaemonIncarnationChallenge, DaemonIncarnationProof), BackendError> {
        self.verify_live_incarnation()?;
        let challenge =
            DaemonIncarnationChallenge::generate(slot, generation).map_err(|_| BackendError)?;
        {
            let mut nonces = self.used_nonces.lock().map_err(|_| BackendError)?;
            if nonces.len() >= MAX_RECORDED_NONCES || !nonces.insert(challenge.nonce) {
                return Err(BackendError);
            }
        }
        let proof = signer.sign_challenge(&challenge, transcript)?;
        verify_daemon_admission(
            &self.verifier_secret,
            self.expected_metadata.incarnation_id,
            &challenge,
            transcript,
            &proof,
        )
        .map_err(|_| BackendError)?;
        self.verify_live_incarnation()?;
        Ok((challenge, proof))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use roxiproxy_core::providers::models::{
        DaemonIncarnationHandle, FileIdentityStamp, sign_daemon_admission,
    };
    use std::{os::unix::fs::PermissionsExt, sync::Arc};

    struct HandleSigner(Arc<DaemonIncarnationHandle>);
    impl DaemonIncarnationSigner for HandleSigner {
        fn sign_challenge(
            &self,
            challenge: &DaemonIncarnationChallenge,
            transcript: &DaemonAdmissionTranscript,
        ) -> Result<DaemonIncarnationProof, BackendError> {
            self.0
                .sign_admission(challenge, transcript)
                .map_err(|_| BackendError)
        }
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

    fn sample_transcript(meta: &DaemonIncarnationMetadata) -> DaemonAdmissionTranscript {
        DaemonAdmissionTranscript {
            boot_id: meta.boot_id,
            slot: 1,
            generation: 1,
            application_id: "org.example.App".to_owned(),
            application_revision: 1,
            group_id: None,
            group_revision: None,
            profile_id: "0123456789abcdef0123456789abcdef".to_owned(),
            profile_revision: 1,
            identity_review_digest: "digest".to_owned(),
            instance_fingerprint: "inst".to_owned(),
            expanded_argv_digest: "argv".to_owned(),
            real_executable_path: meta.executable_path.clone(),
            real_executable_stamp: FileIdentityStamp {
                device: meta.executable_stamp.device,
                inode: meta.executable_stamp.inode,
                size: meta.executable_stamp.size,
                mtime: meta.executable_stamp.mtime,
                mtime_nsec: meta.executable_stamp.mtime_nsec,
                ctime: meta.executable_stamp.ctime,
                ctime_nsec: meta.executable_stamp.ctime_nsec,
                mode: meta.executable_stamp.mode,
                uid: meta.executable_stamp.uid,
            },
            bridge_digest: "bridge".to_owned(),
        }
    }

    #[test]
    fn verifier_rejects_unlocked_daemon_wrong_executable_wrong_secret_and_nonce_replay() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().canonicalize().unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();

        let (lock_file, lock_id) = acquire_test_lock(&runtime);
        let euid = rustix::process::geteuid().as_raw();
        let effective_uid = if euid == 0 { Some(1000) } else { None };
        let fixture = euid == 0;
        let allowed_uid = effective_uid.unwrap_or(euid);

        let handle = Arc::new(
            DaemonIncarnationHandle::publish_for_current_process(&runtime, lock_id, effective_uid)
                .unwrap(),
        );
        let meta = handle.metadata().clone();
        let secret = DaemonIncarnationSecret::from_bytes(*handle.secret().as_bytes()).unwrap();
        let self_exe = fs::canonicalize("/proc/self/exe").unwrap();
        let other_exe = runtime.join("other-daemon");
        fs::write(&other_exe, b"\x7fELF\0other-daemon").unwrap();
        fs::set_permissions(&other_exe, fs::Permissions::from_mode(0o755)).unwrap();

        // Wrong binary (distinct regular ELF stub) must be refused.
        assert!(
            DaemonIncarnationVerifier::new(
                &runtime,
                &other_exe,
                meta.clone(),
                secret.clone(),
                allowed_uid,
                fixture,
            )
            .is_err()
        );

        let verifier = DaemonIncarnationVerifier::new(
            &runtime,
            &self_exe,
            meta.clone(),
            secret,
            allowed_uid,
            fixture,
        )
        .unwrap();
        let transcript = sample_transcript(&meta);
        let signer = HandleSigner(handle.clone());
        verifier
            .authenticate_admission(1, 1, &transcript, &signer)
            .unwrap();

        // Challenge/nonce replay must be rejected.
        let ch = DaemonIncarnationChallenge::generate(1, 1).unwrap();
        let pr =
            sign_daemon_admission(handle.secret(), meta.incarnation_id, &ch, &transcript).unwrap();
        verifier
            .verify_challenge_proof(&ch, &transcript, &pr)
            .unwrap();
        assert!(
            verifier
                .verify_challenge_proof(&ch, &transcript, &pr)
                .is_err()
        );

        // Wrong HMAC secret must fail admission without relying on subprocess spawning.
        let wrong_secret_verifier = DaemonIncarnationVerifier::new(
            &runtime,
            &self_exe,
            meta.clone(),
            DaemonIncarnationSecret::from_bytes([0x11; 32]).unwrap(),
            allowed_uid,
            fixture,
        )
        .unwrap();
        assert!(
            wrong_secret_verifier
                .authenticate_admission(1, 2, &transcript, &signer)
                .is_err()
        );

        // Unlocked daemon.lock must fail even if process is alive.
        drop(lock_file);
        assert!(verifier.verify_live_incarnation().is_err());
        assert!(
            verifier
                .authenticate_admission(1, 2, &transcript, &signer)
                .is_err()
        );

        // Dropping incarnation handle leaves file removed -> verifier still fails.
        drop(handle);
        assert!(verifier.verify_live_incarnation().is_err());

        // Spoofed PID or another binary's metadata cannot pass as the live daemon without spawning.
        let (_l2, lock2) = acquire_test_lock(&runtime);
        let mut spoofed_pid_meta = meta.clone();
        spoofed_pid_meta.pid = u32::MAX;
        spoofed_pid_meta.lock_device = lock2.0;
        spoofed_pid_meta.lock_inode = lock2.1;
        assert!(
            DaemonIncarnationVerifier::new(
                &runtime,
                &self_exe,
                spoofed_pid_meta,
                DaemonIncarnationSecret::from_bytes([0x11; 32]).unwrap(),
                allowed_uid,
                fixture,
            )
            .is_err()
        );

        let other_pinned = ReviewedExecutable::capture_for_owner(
            &other_exe,
            if fixture { 0 } else { allowed_uid },
            None,
        )
        .unwrap();
        let mut spoofed_exe_meta = meta;
        spoofed_exe_meta.pid = std::process::id();
        spoofed_exe_meta.executable_path = other_pinned.path().to_path_buf();
        spoofed_exe_meta.executable_stamp = other_pinned.stamp();
        spoofed_exe_meta.lock_device = lock2.0;
        spoofed_exe_meta.lock_inode = lock2.1;
        assert!(
            DaemonIncarnationVerifier::new(
                &runtime,
                &other_exe,
                spoofed_exe_meta,
                DaemonIncarnationSecret::from_bytes([0x11; 32]).unwrap(),
                allowed_uid,
                fixture,
            )
            .is_err()
        );
    }
}
