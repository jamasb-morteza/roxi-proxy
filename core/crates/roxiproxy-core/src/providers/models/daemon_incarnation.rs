use crate::providers::{errors::ProviderError, models::FileIdentityStamp};
use ring::{
    digest::{SHA256, digest},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub const DAEMON_INCARNATION_SCHEMA_VERSION: u16 = 1;
pub const MAX_DAEMON_INCARNATION_BYTES: u64 = 16 * 1024;
pub const INCARNATION_FILENAME: &str = "incarnation.json";
const ADMISSION_DOMAIN: &[u8] = b"roxiproxy-daemon-admission-v1:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonIncarnationMetadata {
    pub schema_version: u16,
    pub boot_id: [u8; 16],
    pub uid: u32,
    pub pid: u32,
    pub start_ticks: u64,
    pub incarnation_id: [u8; 32],
    pub executable_path: PathBuf,
    pub executable_stamp: FileIdentityStamp,
    pub lock_device: u64,
    pub lock_inode: u64,
    pub user_ns: (u64, u64),
    pub net_ns: (u64, u64),
}

impl DaemonIncarnationMetadata {
    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.schema_version != DAEMON_INCARNATION_SCHEMA_VERSION
            || self.boot_id == [0; 16]
            || self.uid == 0
            || self.uid == u32::MAX
            || self.pid == 0
            || self.start_ticks == 0
            || self.incarnation_id == [0; 32]
            || !self.executable_path.is_absolute()
            || self.lock_inode == 0
            || self.user_ns.1 == 0
            || self.net_ns.1 == 0
        {
            return Err(ProviderError::InvalidField("daemon_incarnation"));
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DaemonIncarnationSecret(Zeroizing<[u8; 32]>);

impl fmt::Debug for DaemonIncarnationSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DaemonIncarnationSecret([REDACTED])")
    }
}

impl DaemonIncarnationSecret {
    pub fn generate() -> Result<Self, ProviderError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(bytes.as_mut())
            .map_err(|_| ProviderError::Credential)?;
        if *bytes == [0u8; 32] {
            return Err(ProviderError::Credential);
        }
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, ProviderError> {
        if bytes == [0u8; 32] {
            return Err(ProviderError::Credential);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonIncarnationChallenge {
    pub nonce: [u8; 32],
    pub slot: u64,
    pub generation: u64,
}

impl DaemonIncarnationChallenge {
    pub fn generate(slot: u64, generation: u64) -> Result<Self, ProviderError> {
        if slot == 0 || generation == 0 {
            return Err(ProviderError::InvalidField("daemon_challenge"));
        }
        let mut nonce = [0u8; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| ProviderError::Credential)?;
        if nonce == [0u8; 32] {
            return Err(ProviderError::Credential);
        }
        Ok(Self {
            nonce,
            slot,
            generation,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonAdmissionTranscript {
    pub boot_id: [u8; 16],
    pub slot: u64,
    pub generation: u64,
    pub application_id: String,
    pub application_revision: u64,
    pub group_id: Option<String>,
    pub group_revision: Option<u64>,
    pub profile_id: String,
    pub profile_revision: u64,
    pub identity_review_digest: String,
    pub instance_fingerprint: String,
    pub expanded_argv_digest: String,
    pub real_executable_path: PathBuf,
    pub real_executable_stamp: FileIdentityStamp,
    pub bridge_digest: String,
}

impl DaemonAdmissionTranscript {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ProviderError> {
        serde_json::to_vec(self).map_err(|_| ProviderError::InvalidField("daemon_transcript"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonIncarnationProof {
    pub incarnation_id: [u8; 32],
    pub challenge_nonce: [u8; 32],
    pub tag: [u8; 32],
}

fn admission_message(
    incarnation_id: [u8; 32],
    challenge: &DaemonIncarnationChallenge,
    transcript: &DaemonAdmissionTranscript,
) -> Result<Vec<u8>, ProviderError> {
    if challenge.slot == 0
        || challenge.generation == 0
        || challenge.nonce == [0u8; 32]
        || incarnation_id == [0; 32]
    {
        return Err(ProviderError::InvalidField("daemon_challenge"));
    }
    let body = transcript.canonical_bytes()?;
    let mut msg = Vec::with_capacity(ADMISSION_DOMAIN.len() + 32 + 32 + 16 + body.len());
    msg.extend_from_slice(ADMISSION_DOMAIN);
    msg.extend_from_slice(&incarnation_id);
    msg.extend_from_slice(&challenge.nonce);
    msg.extend_from_slice(&challenge.slot.to_be_bytes());
    msg.extend_from_slice(&challenge.generation.to_be_bytes());
    msg.extend_from_slice(&body);
    Ok(msg)
}

pub fn sign_daemon_admission(
    secret: &DaemonIncarnationSecret,
    incarnation_id: [u8; 32],
    challenge: &DaemonIncarnationChallenge,
    transcript: &DaemonAdmissionTranscript,
) -> Result<DaemonIncarnationProof, ProviderError> {
    let msg = admission_message(incarnation_id, challenge, transcript)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let signed = hmac::sign(&key, &msg);
    let mut tag = [0u8; 32];
    tag.copy_from_slice(signed.as_ref());
    Ok(DaemonIncarnationProof {
        incarnation_id,
        challenge_nonce: challenge.nonce,
        tag,
    })
}

pub fn verify_daemon_admission(
    secret: &DaemonIncarnationSecret,
    expected_incarnation_id: [u8; 32],
    challenge: &DaemonIncarnationChallenge,
    transcript: &DaemonAdmissionTranscript,
    proof: &DaemonIncarnationProof,
) -> Result<(), ProviderError> {
    if proof.incarnation_id != expected_incarnation_id || proof.challenge_nonce != challenge.nonce {
        return Err(ProviderError::Conflict);
    }
    let msg = admission_message(expected_incarnation_id, challenge, transcript)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, &msg, &proof.tag).map_err(|_| ProviderError::Conflict)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IncarnationEnvelope {
    metadata: DaemonIncarnationMetadata,
    checksum: String,
}

fn metadata_checksum(metadata: &DaemonIncarnationMetadata) -> Result<String, ProviderError> {
    let bytes = serde_json::to_vec(metadata).map_err(|_| ProviderError::Storage)?;
    Ok(hex::encode(digest(&SHA256, &bytes).as_ref()))
}

fn read_boot_id() -> Result<[u8; 16], ProviderError> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| ProviderError::Storage)?;
    let compact = raw.trim().replace('-', "");
    let mut id = [0u8; 16];
    hex::decode_to_slice(&compact, &mut id).map_err(|_| ProviderError::Storage)?;
    if id == [0; 16] {
        return Err(ProviderError::Storage);
    }
    Ok(id)
}

fn read_self_start_ticks() -> Result<u64, ProviderError> {
    let raw = fs::read_to_string("/proc/self/stat").map_err(|_| ProviderError::Storage)?;
    let (_, tail) = raw.rsplit_once(')').ok_or(ProviderError::Storage)?;
    let mut fields = tail.split_whitespace();
    let state = fields.next().ok_or(ProviderError::Storage)?;
    if state == "Z" || state == "X" {
        return Err(ProviderError::Storage);
    }
    fields
        .nth(18)
        .ok_or(ProviderError::Storage)?
        .parse()
        .map_err(|_| ProviderError::Storage)
}

fn ns_identity(path: &Path) -> Result<(u64, u64), ProviderError> {
    let meta = fs::metadata(path).map_err(|_| ProviderError::Storage)?;
    if meta.ino() == 0 {
        return Err(ProviderError::Storage);
    }
    Ok((meta.dev(), meta.ino()))
}

fn resolve_effective_uid(override_uid: Option<u32>) -> Result<u32, ProviderError> {
    if let Some(uid) = override_uid {
        if uid == 0 || uid == u32::MAX {
            return Err(ProviderError::InvalidField("daemon_uid"));
        }
        return Ok(uid);
    }
    let euid = rustix::process::geteuid().as_raw();
    if euid != 0 && euid != u32::MAX {
        return Ok(euid);
    }
    let map = fs::read_to_string("/proc/self/uid_map").map_err(|_| ProviderError::Storage)?;
    let fields: Vec<_> = map.split_whitespace().collect();
    if fields.len() == 3 && fields[0] == "0" && fields[2] == "1" {
        let mapped: u32 = fields[1]
            .parse()
            .map_err(|_| ProviderError::InvalidField("daemon_uid"))?;
        if mapped != 0 && mapped != u32::MAX {
            return Ok(mapped);
        }
    }
    Err(ProviderError::InvalidField("daemon_uid"))
}

fn verify_runtime_dir_owner(runtime_dir: &Path, expected_uid: u32) -> Result<(), ProviderError> {
    if !runtime_dir.is_absolute()
        || fs::canonicalize(runtime_dir).map_err(|_| ProviderError::Storage)? != runtime_dir
    {
        return Err(ProviderError::Storage);
    }
    let meta = fs::symlink_metadata(runtime_dir).map_err(|_| ProviderError::Storage)?;
    if !meta.is_dir() || meta.uid() != expected_uid || meta.mode() & 0o7777 != 0o700 {
        return Err(ProviderError::Storage);
    }
    Ok(())
}

/// Live daemon incarnation guard; publishes checksummed metadata alongside `daemon.lock`
/// and removes the published file on clean drop only if its `(dev, ino)` still matches.
pub struct DaemonIncarnationHandle {
    metadata: DaemonIncarnationMetadata,
    secret: DaemonIncarnationSecret,
    file_path: PathBuf,
    file_identity: (u64, u64),
    owner_uid: u32,
}

impl fmt::Debug for DaemonIncarnationHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonIncarnationHandle")
            .field("metadata", &self.metadata)
            .field("secret", &self.secret)
            .field("file_path", &self.file_path)
            .finish()
    }
}

impl DaemonIncarnationHandle {
    pub fn publish_for_current_process(
        runtime_dir: &Path,
        lock_identity: (u64, u64),
        effective_uid_override: Option<u32>,
    ) -> Result<Self, ProviderError> {
        let owner_uid = rustix::process::geteuid().as_raw();
        verify_runtime_dir_owner(runtime_dir, owner_uid)?;
        if lock_identity.1 == 0 {
            return Err(ProviderError::InvalidField("daemon_lock"));
        }
        let uid = resolve_effective_uid(effective_uid_override)?;
        let executable_path =
            fs::canonicalize("/proc/self/exe").map_err(|_| ProviderError::Storage)?;
        let exe_fd = open(
            &executable_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| ProviderError::Storage)?;
        let exe_meta = File::from(exe_fd)
            .metadata()
            .map_err(|_| ProviderError::Storage)?;
        if !exe_meta.is_file() {
            return Err(ProviderError::Storage);
        }
        let executable_stamp = FileIdentityStamp::from_metadata(&exe_meta);
        let mut incarnation_id = [0u8; 32];
        SystemRandom::new()
            .fill(&mut incarnation_id)
            .map_err(|_| ProviderError::Credential)?;
        let metadata = DaemonIncarnationMetadata {
            schema_version: DAEMON_INCARNATION_SCHEMA_VERSION,
            boot_id: read_boot_id()?,
            uid,
            pid: std::process::id(),
            start_ticks: read_self_start_ticks()?,
            incarnation_id,
            executable_path,
            executable_stamp,
            lock_device: lock_identity.0,
            lock_inode: lock_identity.1,
            user_ns: ns_identity(Path::new("/proc/self/ns/user"))?,
            net_ns: ns_identity(Path::new("/proc/self/ns/net"))?,
        };
        metadata.validate()?;
        let secret = DaemonIncarnationSecret::generate()?;

        let checksum = metadata_checksum(&metadata)?;
        let envelope = IncarnationEnvelope {
            metadata: metadata.clone(),
            checksum,
        };
        let encoded = serde_json::to_vec(&envelope).map_err(|_| ProviderError::Storage)?;
        if encoded.len() as u64 > MAX_DAEMON_INCARNATION_BYTES {
            return Err(ProviderError::Storage);
        }

        let file_path = runtime_dir.join(INCARNATION_FILENAME);
        let tmp_path = runtime_dir.join(format!("{INCARNATION_FILENAME}.tmp.{}", metadata.pid));
        let _ = fs::remove_file(&tmp_path);
        let tmp_fd = open(
            &tmp_path,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|_| ProviderError::Storage)?;
        let mut tmp_file = File::from(tmp_fd);
        let tmp_meta = tmp_file.metadata().map_err(|_| ProviderError::Storage)?;
        if !tmp_meta.is_file()
            || tmp_meta.uid() != owner_uid
            || tmp_meta.nlink() != 1
            || tmp_meta.mode() & 0o7777 != 0o600
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(ProviderError::Storage);
        }
        if tmp_file.write_all(&encoded).is_err() || tmp_file.sync_all().is_err() {
            let _ = fs::remove_file(&tmp_path);
            return Err(ProviderError::Storage);
        }
        drop(tmp_file);
        if fs::rename(&tmp_path, &file_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return Err(ProviderError::Storage);
        }
        File::open(runtime_dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| ProviderError::Storage)?;
        let final_meta = fs::symlink_metadata(&file_path).map_err(|_| ProviderError::Storage)?;
        if !final_meta.is_file()
            || final_meta.uid() != owner_uid
            || final_meta.nlink() != 1
            || final_meta.mode() & 0o7777 != 0o600
        {
            return Err(ProviderError::Storage);
        }
        Ok(Self {
            metadata,
            secret,
            file_path,
            file_identity: (final_meta.dev(), final_meta.ino()),
            owner_uid,
        })
    }

    pub fn metadata(&self) -> &DaemonIncarnationMetadata {
        &self.metadata
    }

    pub fn secret(&self) -> &DaemonIncarnationSecret {
        &self.secret
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    pub fn sign_admission(
        &self,
        challenge: &DaemonIncarnationChallenge,
        transcript: &DaemonAdmissionTranscript,
    ) -> Result<DaemonIncarnationProof, ProviderError> {
        sign_daemon_admission(
            &self.secret,
            self.metadata.incarnation_id,
            challenge,
            transcript,
        )
    }
}

impl Drop for DaemonIncarnationHandle {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.file_path)
            && meta.is_file()
            && meta.uid() == self.owner_uid
            && (meta.dev(), meta.ino()) == self.file_identity
        {
            let _ = fs::remove_file(&self.file_path);
        }
    }
}

pub fn read_verified_incarnation_metadata(
    runtime_dir: &Path,
    expected_file_owner_uid: u32,
) -> Result<DaemonIncarnationMetadata, ProviderError> {
    verify_runtime_dir_owner(runtime_dir, expected_file_owner_uid)?;
    let path = runtime_dir.join(INCARNATION_FILENAME);
    let sym = fs::symlink_metadata(&path).map_err(|_| ProviderError::NotFound)?;
    if !sym.is_file()
        || sym.uid() != expected_file_owner_uid
        || sym.nlink() != 1
        || sym.mode() & 0o7777 != 0o600
        || sym.len() > MAX_DAEMON_INCARNATION_BYTES
    {
        return Err(ProviderError::Storage);
    }
    let fd = open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ProviderError::Storage)?;
    let file = File::from(fd);
    let opened = file.metadata().map_err(|_| ProviderError::Storage)?;
    if !opened.is_file()
        || opened.dev() != sym.dev()
        || opened.ino() != sym.ino()
        || opened.uid() != expected_file_owner_uid
        || opened.nlink() != 1
        || opened.mode() & 0o7777 != 0o600
    {
        return Err(ProviderError::Storage);
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    file.take(MAX_DAEMON_INCARNATION_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ProviderError::Storage)?;
    if bytes.len() as u64 > MAX_DAEMON_INCARNATION_BYTES {
        return Err(ProviderError::Storage);
    }
    let envelope: IncarnationEnvelope =
        serde_json::from_slice(&bytes).map_err(|_| ProviderError::Storage)?;
    if metadata_checksum(&envelope.metadata)? != envelope.checksum {
        return Err(ProviderError::Storage);
    }
    envelope.metadata.validate()?;
    Ok(envelope.metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn dummy_transcript(meta: &DaemonIncarnationMetadata) -> DaemonAdmissionTranscript {
        DaemonAdmissionTranscript {
            boot_id: meta.boot_id,
            slot: 1,
            generation: 1,
            application_id: "org.example.App".to_owned(),
            application_revision: 3,
            group_id: Some("grp_1".to_owned()),
            group_revision: Some(2),
            profile_id: "0123456789abcdef0123456789abcdef".to_owned(),
            profile_revision: 5,
            identity_review_digest: "id-digest".to_owned(),
            instance_fingerprint: "inst-fp".to_owned(),
            expanded_argv_digest: "argv-digest".to_owned(),
            real_executable_path: meta.executable_path.clone(),
            real_executable_stamp: meta.executable_stamp.clone(),
            bridge_digest: "bridge-digest".to_owned(),
        }
    }

    #[test]
    fn incarnation_publish_read_cleanup_and_tamper_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().canonicalize().unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let lock_path = runtime.join("daemon.lock");
        fs::write(&lock_path, b"").unwrap();
        let lock_meta = fs::metadata(&lock_path).unwrap();

        let uid_override = if rustix::process::geteuid().as_raw() == 0 {
            Some(1000)
        } else {
            None
        };
        let handle = DaemonIncarnationHandle::publish_for_current_process(
            &runtime,
            (lock_meta.dev(), lock_meta.ino()),
            uid_override,
        )
        .unwrap();
        let owner = rustix::process::geteuid().as_raw();
        let read_back = read_verified_incarnation_metadata(&runtime, owner).unwrap();
        assert_eq!(&read_back, handle.metadata());

        // Redacted debug output never contains raw secret bytes.
        let secret_hex = hex::encode(handle.secret().as_bytes());
        assert!(!format!("{handle:?}").contains(&secret_hex));
        assert!(!format!("{:?}", handle.secret()).contains(&secret_hex));

        // Clean drop removes file.
        let path = handle.file_path().to_path_buf();
        assert!(path.exists());
        drop(handle);
        assert!(!path.exists());

        // Re-publish to test tamper, hardlink, symlink, mode, and replaced-inode preservation.
        let handle = DaemonIncarnationHandle::publish_for_current_process(
            &runtime,
            (lock_meta.dev(), lock_meta.ino()),
            uid_override,
        )
        .unwrap();
        let raw = fs::read(&path).unwrap();
        let mut parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        parsed["metadata"]["pid"] = serde_json::json!(999_999);
        fs::write(&path, serde_json::to_vec(&parsed).unwrap()).unwrap();
        assert!(read_verified_incarnation_metadata(&runtime, owner).is_err());

        // Restore valid bytes on the original inode before testing mode & hardlink & symlink.
        fs::write(&path, &raw).unwrap();
        assert!(read_verified_incarnation_metadata(&runtime, owner).is_ok());

        let hardlink = runtime.join("hardlink.json");
        fs::hard_link(&path, &hardlink).unwrap();
        assert!(read_verified_incarnation_metadata(&runtime, owner).is_err());
        fs::remove_file(&hardlink).unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_verified_incarnation_metadata(&runtime, owner).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        // Replace with symlink; Drop must NOT delete a symlink with another inode.
        fs::remove_file(&path).unwrap();
        let dummy = runtime.join("dummy");
        fs::write(&dummy, b"{}").unwrap();
        symlink(&dummy, &path).unwrap();
        assert!(read_verified_incarnation_metadata(&runtime, owner).is_err());
        drop(handle);
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn admission_proof_binds_secret_incarnation_challenge_and_transcript() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().canonicalize().unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let lock_path = runtime.join("daemon.lock");
        fs::write(&lock_path, b"").unwrap();
        let lock_meta = fs::metadata(&lock_path).unwrap();
        let uid_override = if rustix::process::geteuid().as_raw() == 0 {
            Some(1000)
        } else {
            None
        };
        let handle = DaemonIncarnationHandle::publish_for_current_process(
            &runtime,
            (lock_meta.dev(), lock_meta.ino()),
            uid_override,
        )
        .unwrap();
        let meta = handle.metadata();
        let transcript = dummy_transcript(meta);
        let challenge = DaemonIncarnationChallenge::generate(1, 1).unwrap();
        let proof = handle.sign_admission(&challenge, &transcript).unwrap();

        verify_daemon_admission(
            handle.secret(),
            meta.incarnation_id,
            &challenge,
            &transcript,
            &proof,
        )
        .unwrap();

        // Wrong secret rejected.
        let wrong_secret = DaemonIncarnationSecret::from_bytes([0x5a; 32]).unwrap();
        assert!(
            verify_daemon_admission(
                &wrong_secret,
                meta.incarnation_id,
                &challenge,
                &transcript,
                &proof
            )
            .is_err()
        );

        // Wrong incarnation ID rejected.
        let mut wrong_id = meta.incarnation_id;
        wrong_id[0] ^= 1;
        assert!(
            verify_daemon_admission(handle.secret(), wrong_id, &challenge, &transcript, &proof)
                .is_err()
        );

        // Tampered transcript field rejected.
        let mut changed = transcript.clone();
        changed.application_revision += 1;
        assert!(
            verify_daemon_admission(
                handle.secret(),
                meta.incarnation_id,
                &challenge,
                &changed,
                &proof
            )
            .is_err()
        );

        // Replayed proof against fresh challenge nonce rejected.
        let replay_challenge = DaemonIncarnationChallenge::generate(1, 1).unwrap();
        assert!(
            verify_daemon_admission(
                handle.secret(),
                meta.incarnation_id,
                &replay_challenge,
                &transcript,
                &proof,
            )
            .is_err()
        );
    }
}
