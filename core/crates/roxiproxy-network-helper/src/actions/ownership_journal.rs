//! Crash-consistent, single-writer route ownership journal.
//! The checksum detects corruption; filesystem ownership/mode and flock
//! provide local protection. It is not a MAC against a privileged writer.
use crate::models::{RoutePhase, RouteSpec};
use ring::digest::{SHA256, digest};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const SCHEMA_VERSION: u16 = 1;
const MAX_BYTES: u64 = 256 * 1024;
const MAX_ENTRIES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JournalError {
    #[error("ownership journal I/O failed")]
    Io,
    #[error("ownership journal path or permissions are unsafe")]
    Unsafe,
    #[error("ownership journal is corrupt or unsupported")]
    Corrupt,
    #[error("ownership journal is already held by another controller")]
    Busy,
    #[error("ownership journal is poisoned after an uncertain write")]
    Poisoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum JournalIntent {
    Admission,
    None,
    Block,
    Install,
    Activate,
    Withdraw,
    Remove,
    Release,
    Recover,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JournalEntry {
    pub spec: RouteSpec,
    pub phase: RoutePhase,
    pub intent: JournalIntent,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JournalPayload {
    pub sequence: u64,
    pub generations: BTreeMap<u64, u64>,
    pub entries: BTreeMap<u64, JournalEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalEnvelope {
    schema_version: u16,
    payload: JournalPayload,
    checksum: String,
}

pub struct OwnershipJournal {
    directory: PathBuf,
    path: PathBuf,
    _lock: File,
    payload: JournalPayload,
    poisoned: bool,
}

fn safe_owned_file(metadata: &fs::Metadata, uid: u32) -> bool {
    metadata.is_file()
        && metadata.uid() == uid
        && metadata.nlink() == 1
        && metadata.mode() & 0o777 == 0o600
        && metadata.mode() & 0o7000 == 0
}
fn validate_payload(payload: &JournalPayload) -> Result<(), JournalError> {
    if payload.generations.len() > MAX_ENTRIES
        || payload.entries.len() > MAX_ENTRIES
        || payload
            .generations
            .iter()
            .any(|(slot, generation)| *slot == 0 || *generation == 0)
        || payload.entries.iter().any(|(slot, entry)| {
            *slot == 0
                || entry.spec.key.slot != *slot
                || entry.spec.key.generation == 0
                || payload
                    .generations
                    .get(slot)
                    .is_none_or(|high| *high < entry.spec.key.generation)
                || entry.spec.owner.peer.uid == 0
                || entry.spec.owner.peer.pid == 0
                || entry.spec.owner.start_ticks == 0
                || entry.spec.owner.scope_inode == 0
                || entry.spec.owner.net_inode == 0
                || entry.spec.owner.user_inode == 0
                || entry.spec.owner.boot_id == [0; 16]
                || entry.spec.revisions.application == 0
                || entry.spec.revisions.profile == 0
                || entry.spec.revisions.group == Some(0)
                || !matches!(
                    (entry.phase, entry.intent),
                    (
                        RoutePhase::Pending,
                        JournalIntent::Admission | JournalIntent::Block
                    ) | (
                        RoutePhase::Blocked,
                        JournalIntent::None
                            | JournalIntent::Install
                            | JournalIntent::Activate
                            | JournalIntent::Remove
                            | JournalIntent::Release
                            | JournalIntent::Withdraw
                    ) | (
                        RoutePhase::Active,
                        JournalIntent::None | JournalIntent::Withdraw
                    ) | (
                        RoutePhase::RecoveryRequired,
                        JournalIntent::Withdraw | JournalIntent::Recover
                    )
                )
        })
    {
        return Err(JournalError::Corrupt);
    }
    Ok(())
}
fn checksum(payload: &JournalPayload) -> Result<String, JournalError> {
    let bytes = serde_json::to_vec(payload).map_err(|_| JournalError::Corrupt)?;
    Ok(hex::encode(digest(&SHA256, &bytes).as_ref()))
}

impl OwnershipJournal {
    /// Open an existing private directory. Creating or traversing an
    /// untrusted parent is deliberately outside this API.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, JournalError> {
        let directory = directory.as_ref();
        if !directory.is_absolute() {
            return Err(JournalError::Unsafe);
        }
        let metadata = fs::symlink_metadata(directory).map_err(|_| JournalError::Io)?;
        let uid = rustix::process::geteuid().as_raw();
        if !metadata.is_dir()
            || metadata.uid() != uid
            || metadata.mode() & 0o077 != 0
            || metadata.mode() & 0o7000 != 0
            || fs::canonicalize(directory).map_err(|_| JournalError::Io)? != directory
        {
            return Err(JournalError::Unsafe);
        }
        let lock_path = directory.join("journal.lock");
        let lock_fd = open(
            &lock_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_retain(0o600),
        )
        .map_err(|_| JournalError::Unsafe)?;
        let lock = File::from(lock_fd);
        let lock_metadata = lock.metadata().map_err(|_| JournalError::Io)?;
        if !safe_owned_file(&lock_metadata, uid) {
            return Err(JournalError::Unsafe);
        }
        flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|_| JournalError::Busy)?;

        let path = directory.join("ownership.json");
        let payload = match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => JournalPayload::default(),
            Err(_) => return Err(JournalError::Io),
            Ok(path_metadata) => {
                if !safe_owned_file(&path_metadata, uid) || path_metadata.len() > MAX_BYTES {
                    return Err(JournalError::Unsafe);
                }
                let fd = open(
                    &path,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| JournalError::Unsafe)?;
                let file = File::from(fd);
                let opened = file.metadata().map_err(|_| JournalError::Io)?;
                if opened.dev() != path_metadata.dev() || opened.ino() != path_metadata.ino() {
                    return Err(JournalError::Unsafe);
                }
                let mut bytes = Vec::with_capacity(opened.len() as usize);
                file.take(MAX_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|_| JournalError::Io)?;
                if bytes.len() as u64 > MAX_BYTES {
                    return Err(JournalError::Corrupt);
                }
                let envelope: JournalEnvelope =
                    serde_json::from_slice(&bytes).map_err(|_| JournalError::Corrupt)?;
                if envelope.schema_version != SCHEMA_VERSION
                    || checksum(&envelope.payload)? != envelope.checksum
                {
                    return Err(JournalError::Corrupt);
                }
                validate_payload(&envelope.payload)?;
                envelope.payload
            }
        };
        validate_payload(&payload)?;
        Ok(Self {
            directory: directory.to_owned(),
            path,
            _lock: lock,
            payload,
            poisoned: false,
        })
    }

    pub(super) fn payload(&self) -> &JournalPayload {
        &self.payload
    }

    pub fn is_empty(&self) -> bool {
        self.payload.entries.is_empty()
    }
    pub(crate) fn has_slot_entry(&self, slot: u64) -> bool {
        self.payload.entries.contains_key(&slot)
    }
    pub(crate) fn slot_generation(&self, slot: u64) -> Option<u64> {
        self.payload.generations.get(&slot).copied()
    }
    pub(crate) fn generations(&self) -> &BTreeMap<u64, u64> {
        &self.payload.generations
    }
    pub(super) fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    pub(super) fn commit(&mut self, mut payload: JournalPayload) -> Result<(), JournalError> {
        if self.poisoned {
            return Err(JournalError::Poisoned);
        }
        payload.sequence = match self.payload.sequence.checked_add(1) {
            Some(sequence) => sequence,
            None => {
                self.poisoned = true;
                return Err(JournalError::Corrupt);
            }
        };
        if let Err(error) = validate_payload(&payload) {
            self.poisoned = true;
            return Err(error);
        }
        let envelope = JournalEnvelope {
            schema_version: SCHEMA_VERSION,
            checksum: match checksum(&payload) {
                Ok(value) => value,
                Err(error) => {
                    self.poisoned = true;
                    return Err(error);
                }
            },
            payload: payload.clone(),
        };
        let bytes = match serde_json::to_vec(&envelope) {
            Ok(bytes) if bytes.len() as u64 <= MAX_BYTES => bytes,
            _ => {
                self.poisoned = true;
                return Err(JournalError::Corrupt);
            }
        };
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) if !safe_owned_file(&metadata, rustix::process::geteuid().as_raw()) => {
                self.poisoned = true;
                return Err(JournalError::Unsafe);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                self.poisoned = true;
                return Err(JournalError::Io);
            }
        }
        let result = (|| {
            let mut temporary =
                tempfile::NamedTempFile::new_in(&self.directory).map_err(|_| JournalError::Io)?;
            temporary
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| JournalError::Io)?;
            temporary.write_all(&bytes).map_err(|_| JournalError::Io)?;
            temporary
                .as_file()
                .sync_all()
                .map_err(|_| JournalError::Io)?;
            temporary
                .persist(&self.path)
                .map_err(|_| JournalError::Io)?;
            File::open(&self.directory)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| JournalError::Io)?;
            Ok::<(), JournalError>(())
        })();
        if result.is_err() {
            self.poisoned = true;
            return result;
        }
        self.payload = payload;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn private_directory() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    #[test]
    fn atomic_empty_snapshot_round_trips_with_monotonic_sequence() {
        let directory = private_directory();
        {
            let mut journal = OwnershipJournal::open(directory.path()).unwrap();
            journal.commit(JournalPayload::default()).unwrap();
            assert_eq!(journal.payload().sequence, 1);
        }
        let journal = OwnershipJournal::open(directory.path()).unwrap();
        assert_eq!(journal.payload().sequence, 1);
        assert!(journal.payload().entries.is_empty());
    }

    #[test]
    fn exclusive_lock_rejects_a_second_controller() {
        let directory = private_directory();
        let first = OwnershipJournal::open(directory.path()).unwrap();
        assert!(matches!(
            OwnershipJournal::open(directory.path()),
            Err(JournalError::Busy)
        ));
        drop(first);
        assert!(OwnershipJournal::open(directory.path()).is_ok());
    }

    #[test]
    fn rejects_non_private_directories_and_symlink_endpoints() {
        let directory = private_directory();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            OwnershipJournal::open(directory.path()),
            Err(JournalError::Unsafe)
        ));

        let directory = private_directory();
        let target = directory.path().join("target");
        fs::write(&target, b"lock").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, directory.path().join("journal.lock")).unwrap();
        assert!(matches!(
            OwnershipJournal::open(directory.path()),
            Err(JournalError::Unsafe)
        ));
    }

    #[test]
    fn invalid_commit_poisons_the_writer() {
        let directory = private_directory();
        let mut journal = OwnershipJournal::open(directory.path()).unwrap();
        let mut invalid = JournalPayload::default();
        invalid.generations.insert(0, 1);
        assert_eq!(journal.commit(invalid), Err(JournalError::Corrupt));
        assert!(journal.is_poisoned());
        assert_eq!(
            journal.commit(JournalPayload::default()),
            Err(JournalError::Poisoned)
        );
    }

    #[test]
    fn rejects_hardlinked_journal_and_checksum_corruption() {
        let directory = private_directory();
        {
            let mut journal = OwnershipJournal::open(directory.path()).unwrap();
            journal.commit(JournalPayload::default()).unwrap();
        }
        let path = directory.path().join("ownership.json");
        let hardlink = directory.path().join("journal-copy");
        fs::hard_link(&path, &hardlink).unwrap();
        assert!(matches!(
            OwnershipJournal::open(directory.path()),
            Err(JournalError::Unsafe)
        ));
        fs::remove_file(hardlink).unwrap();

        let mut bytes = fs::read(&path).unwrap();
        let index = bytes.iter().position(|byte| *byte == b'1').unwrap();
        bytes[index] = b'2';
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            OwnershipJournal::open(directory.path()),
            Err(JournalError::Corrupt)
        ));
    }
}
