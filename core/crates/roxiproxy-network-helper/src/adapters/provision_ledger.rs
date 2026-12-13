//! Exclusive durable reservation before allocating any kernel object.
use super::host_attestation::{boot_id, identity};
use crate::{
    contracts::BackendError,
    models::{ProvisionPhase, ProvisionRecord, RouteKey},
};
use ring::digest::{SHA256, digest};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const LIMIT: u64 = 4096;
const MAX_RECORDS: usize = 4096;

pub(super) fn private_directory(path: &Path) -> Result<(), BackendError> {
    let m = fs::symlink_metadata(path).map_err(|_| BackendError)?;
    if !path.is_absolute()
        || !m.is_dir()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.mode() & 0o7777 != 0o700
        || fs::canonicalize(path).map_err(|_| BackendError)? != path
    {
        return Err(BackendError);
    }
    Ok(())
}

pub(super) fn validate_key(key: RouteKey) -> Result<(), BackendError> {
    if key.slot == 0 || key.generation == 0 {
        return Err(BackendError);
    }
    Ok(())
}

pub(super) fn record_name(key: RouteKey) -> String {
    format!("{}-{}.json", key.slot, key.generation)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    record: ProvisionRecord,
    checksum: String,
}
fn checksum(record: &ProvisionRecord) -> Result<String, BackendError> {
    let bytes = serde_json::to_vec(record).map_err(|_| BackendError)?;
    Ok(hex::encode(digest(&SHA256, &bytes).as_ref()))
}
fn encode(record: ProvisionRecord) -> Result<Vec<u8>, BackendError> {
    serde_json::to_vec(&Envelope {
        record,
        checksum: checksum(&record)?,
    })
    .map_err(|_| BackendError)
}
fn terminal(phase: ProvisionPhase) -> bool {
    matches!(
        phase,
        ProvisionPhase::Released | ProvisionPhase::PriorBootRetired
    )
}
fn valid(record: &ProvisionRecord) -> bool {
    let scope = record.scope.is_some();
    let network = record.network.is_some();
    let anchored = record.anchor.is_some();
    let mounted = record.anchor.is_some_and(|a| a.mount.is_some());
    record.anchor.is_none_or(|a| {
        a.directory.1 != 0
            && a.placeholder.1 != 0
            && a.mount_namespace.1 != 0
            && a.parent_mount != 0
            && a.mount.is_none_or(|id| id != 0 && id != a.parent_mount)
            && scope
            && network
    }) && record.version == 1
        && record.boot_id != [0; 16]
        && record.key.slot != 0
        && record.key.generation != 0
        && !record.scope.is_some_and(|(_, i)| i == 0)
        && !record.network.is_some_and(|(_, i)| i == 0)
        && match record.phase {
            ProvisionPhase::Preparing => !scope && !network && !anchored,
            ProvisionPhase::ScopeCreated => scope && !network && !anchored,
            ProvisionPhase::NamespaceCreated => scope && network && !anchored,
            ProvisionPhase::AnchorPrepared => scope && network && anchored && !mounted,
            ProvisionPhase::AnchorMounted => scope && network && mounted,
            ProvisionPhase::Quarantined
            | ProvisionPhase::BridgeStarting
            | ProvisionPhase::BridgeReady
            | ProvisionPhase::BridgeRevoking => scope && network && (!anchored || mounted),
            ProvisionPhase::Releasing | ProvisionPhase::Released => scope,
            ProvisionPhase::PriorBootRetired => scope || !network,
        }
}

fn read_record(path: &Path) -> Result<ProvisionRecord, BackendError> {
    let m = fs::symlink_metadata(path).map_err(|_| BackendError)?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.mode() & 0o7777 != 0o600
        || m.len() > LIMIT
    {
        return Err(BackendError);
    }
    let file = File::open(path).map_err(|_| BackendError)?;
    if identity(&file)? != (m.dev(), m.ino()) {
        return Err(BackendError);
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| BackendError)?;
    if bytes.len() as u64 > LIMIT {
        return Err(BackendError);
    }
    let envelope: Envelope = serde_json::from_slice(&bytes).map_err(|_| BackendError)?;
    let record = envelope.record;
    if !valid(&record)
        || checksum(&record)? != envelope.checksum
        || path.file_name().and_then(|v| v.to_str()) != Some(&record_name(record.key))
    {
        return Err(BackendError);
    }
    Ok(record)
}

pub(crate) struct ProvisionLedger {
    directory: PathBuf,
    lock: File,
}
impl ProvisionLedger {
    pub(crate) fn open(state: &Path) -> Result<Self, BackendError> {
        private_directory(state)?;
        let directory = state.join("provisioning");
        match fs::create_dir(&directory) {
            Ok(()) => {
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                    .map_err(|_| BackendError)?;
                File::open(state)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| BackendError)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(BackendError),
        }
        private_directory(&directory)?;
        // Lock the directory itself; no replaceable lock pathname.
        let lock = File::open(&directory).map_err(|_| BackendError)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|_| BackendError)?;
        Ok(Self { directory, lock })
    }
    fn verify(&self) -> Result<(), BackendError> {
        private_directory(&self.directory)?;
        if identity(&self.lock)?
            != identity(&File::open(&self.directory).map_err(|_| BackendError)?)?
        {
            return Err(BackendError);
        }
        Ok(())
    }
    pub(super) fn records(&self) -> Result<Vec<ProvisionRecord>, BackendError> {
        self.verify()?;
        let mut records = Vec::new();
        for entry in fs::read_dir(&self.directory).map_err(|_| BackendError)? {
            if records.len() >= MAX_RECORDS {
                return Err(BackendError);
            }
            let path = entry.map_err(|_| BackendError)?.path();
            records.push(read_record(&path)?);
        }
        Ok(records)
    }
    /// An incomplete reservation is never silently discarded, even when
    /// the namespace keeper no longer exists. No readiness on ambiguity.
    pub(crate) fn require_clear(&self) -> Result<(), BackendError> {
        if self.records()?.iter().any(|r| !terminal(r.phase)) {
            return Err(BackendError);
        }
        Ok(())
    }
    /// Reboot destroys these boot-local, unexposed boundaries. Retire
    /// previous-boot records without touching any current cgroup or namespace.
    pub(crate) fn retire_prior_boots(&self) -> Result<(), BackendError> {
        let current = boot_id()?;
        for record in self.records()? {
            if !terminal(record.phase) && record.boot_id != current {
                self.advance(
                    record,
                    ProvisionRecord {
                        phase: ProvisionPhase::PriorBootRetired,
                        ..record
                    },
                )?;
            }
        }
        Ok(())
    }
    pub(super) fn reserve(&self, key: RouteKey) -> Result<ProvisionRecord, BackendError> {
        validate_key(key)?;
        let records = self.records()?;
        if records.len() >= MAX_RECORDS
            || records.iter().any(|r| {
                !terminal(r.phase) || (r.key.slot == key.slot && r.key.generation >= key.generation)
            })
        {
            return Err(BackendError);
        }
        let record = ProvisionRecord {
            version: 1,
            key,
            boot_id: boot_id()?,
            phase: ProvisionPhase::Preparing,
            scope: None,
            network: None,
            anchor: None,
        };
        let path = self.directory.join(record_name(key));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| BackendError)?;
        file.write_all(&encode(record)?).map_err(|_| BackendError)?;
        file.sync_all().map_err(|_| BackendError)?;
        self.lock.sync_all().map_err(|_| BackendError)?;
        Ok(record)
    }
    pub(super) fn advance(
        &self,
        previous: ProvisionRecord,
        next: ProvisionRecord,
    ) -> Result<(), BackendError> {
        self.verify()?;
        let path = self.directory.join(record_name(previous.key));
        if read_record(&path)? != previous
            || next.key != previous.key
            || next.version != previous.version
            || next.boot_id != previous.boot_id
            || !matches!(
                (previous.phase, next.phase),
                (ProvisionPhase::Preparing, ProvisionPhase::ScopeCreated)
                    | (
                        ProvisionPhase::ScopeCreated,
                        ProvisionPhase::NamespaceCreated
                    )
                    | (
                        ProvisionPhase::NamespaceCreated,
                        ProvisionPhase::Quarantined
                    )
                    | (
                        ProvisionPhase::NamespaceCreated,
                        ProvisionPhase::AnchorPrepared
                    )
                    | (
                        ProvisionPhase::AnchorPrepared,
                        ProvisionPhase::AnchorMounted
                    )
                    | (ProvisionPhase::AnchorMounted, ProvisionPhase::Quarantined)
                    | (ProvisionPhase::Quarantined, ProvisionPhase::BridgeStarting)
                    | (ProvisionPhase::BridgeStarting, ProvisionPhase::BridgeReady)
                    | (ProvisionPhase::BridgeReady, ProvisionPhase::BridgeRevoking)
                    | (
                        ProvisionPhase::ScopeCreated
                            | ProvisionPhase::NamespaceCreated
                            | ProvisionPhase::AnchorPrepared
                            | ProvisionPhase::AnchorMounted
                            | ProvisionPhase::Quarantined
                            | ProvisionPhase::BridgeStarting
                            | ProvisionPhase::BridgeReady
                            | ProvisionPhase::BridgeRevoking,
                        ProvisionPhase::Releasing
                    )
                    | (ProvisionPhase::Releasing, ProvisionPhase::Released)
                    | (
                        ProvisionPhase::Preparing
                            | ProvisionPhase::ScopeCreated
                            | ProvisionPhase::NamespaceCreated
                            | ProvisionPhase::AnchorPrepared
                            | ProvisionPhase::AnchorMounted
                            | ProvisionPhase::Quarantined
                            | ProvisionPhase::BridgeStarting
                            | ProvisionPhase::BridgeReady
                            | ProvisionPhase::BridgeRevoking
                            | ProvisionPhase::Releasing,
                        ProvisionPhase::PriorBootRetired
                    )
            )
        {
            return Err(BackendError);
        }
        if !valid(&next)
            || (next.phase == ProvisionPhase::PriorBootRetired && previous.boot_id == boot_id()?)
            || (previous.scope.is_some() && previous.scope != next.scope)
            || (previous.network.is_some() && previous.network != next.network)
            || match (previous.anchor, next.anchor) {
                (None, None) => false,
                (None, Some(_)) => next.phase != ProvisionPhase::AnchorPrepared,
                (Some(a), Some(b)) if next.phase == ProvisionPhase::AnchorMounted => {
                    a.mount.is_some()
                        || b.mount.is_none()
                        || a != crate::models::AnchorIdentity { mount: None, ..b }
                }
                (Some(a), Some(b)) => a != b,
                (Some(_), None) => true,
            }
        {
            return Err(BackendError);
        }
        let mut tmp = tempfile::NamedTempFile::new_in(&self.directory).map_err(|_| BackendError)?;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| BackendError)?;
        tmp.write_all(&encode(next)?).map_err(|_| BackendError)?;
        tmp.as_file().sync_all().map_err(|_| BackendError)?;
        tmp.persist(&path).map_err(|_| BackendError)?;
        self.lock.sync_all().map_err(|_| BackendError)?;
        Ok(())
    }
}
use std::os::unix::fs::OpenOptionsExt;

#[cfg(test)]
mod tests {
    use super::*;
    fn state() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
        d
    }
    #[test]
    fn anchor_checkpoints_are_monotonic_and_legacy_checksum_remains_valid() {
        let d = state();
        let ledger = ProvisionLedger::open(d.path()).unwrap();
        let initial = ledger
            .reserve(RouteKey {
                slot: 41,
                generation: 1,
            })
            .unwrap();
        let raw = serde_json::to_value(initial).unwrap();
        assert!(raw.get("anchor").is_none());
        // Old records serialize byte-for-byte as before (including checksum).
        let legacy = serde_json::json!({
            "version":1,"key":{"slot":41,"generation":1},"boot_id":initial.boot_id,
            "phase":"preparing","scope":null,"network":null
        });
        let old: ProvisionRecord = serde_json::from_value(legacy).unwrap();
        assert_eq!(encode(old).unwrap(), encode(initial).unwrap());
        let scope = ProvisionRecord {
            phase: ProvisionPhase::ScopeCreated,
            scope: Some((1, 2)),
            ..initial
        };
        ledger.advance(initial, scope).unwrap();
        let ns = ProvisionRecord {
            phase: ProvisionPhase::NamespaceCreated,
            network: Some((3, 4)),
            ..scope
        };
        ledger.advance(scope, ns).unwrap();
        let a = crate::models::AnchorIdentity {
            directory: (5, 6),
            placeholder: (5, 7),
            mount_namespace: (3, 8),
            parent_mount: 9,
            mount: None,
        };
        let prepared = ProvisionRecord {
            phase: ProvisionPhase::AnchorPrepared,
            anchor: Some(a),
            ..ns
        };
        ledger.advance(ns, prepared).unwrap();
        assert!(
            ledger
                .advance(
                    prepared,
                    ProvisionRecord {
                        phase: ProvisionPhase::Quarantined,
                        ..prepared
                    }
                )
                .is_err()
        );
        let mounted = ProvisionRecord {
            phase: ProvisionPhase::AnchorMounted,
            anchor: Some(crate::models::AnchorIdentity {
                mount: Some(10),
                ..a
            }),
            ..prepared
        };
        assert!(
            ledger
                .advance(
                    prepared,
                    ProvisionRecord {
                        anchor: Some(crate::models::AnchorIdentity {
                            mount: Some(9),
                            ..a
                        }),
                        ..mounted
                    }
                )
                .is_err()
        );
        assert!(
            ledger
                .advance(
                    prepared,
                    ProvisionRecord {
                        anchor: Some(crate::models::AnchorIdentity {
                            directory: (5, 11),
                            mount: Some(10),
                            ..a
                        }),
                        ..mounted
                    }
                )
                .is_err()
        );
        ledger.advance(prepared, mounted).unwrap();
        let ready = ProvisionRecord {
            phase: ProvisionPhase::Quarantined,
            ..mounted
        };
        assert!(
            ledger
                .advance(
                    mounted,
                    ProvisionRecord {
                        anchor: None,
                        ..ready
                    }
                )
                .is_err()
        );
        ledger.advance(mounted, ready).unwrap();
        drop(ledger);
        let ledger = ProvisionLedger::open(d.path()).unwrap();
        assert_eq!(ledger.records().unwrap(), vec![ready]);
        assert!(ledger.require_clear().is_err());
        let releasing = ProvisionRecord {
            phase: ProvisionPhase::Releasing,
            ..ready
        };
        ledger.advance(ready, releasing).unwrap();
        ledger
            .advance(
                releasing,
                ProvisionRecord {
                    phase: ProvisionPhase::Released,
                    ..releasing
                },
            )
            .unwrap();
        ledger.require_clear().unwrap();
    }

    #[test]
    fn incomplete_reservation_survives_restart_and_blocks_service() {
        let d = state();
        let k = RouteKey {
            slot: 1,
            generation: 1,
        };
        let ledger = ProvisionLedger::open(d.path()).unwrap();
        ledger.reserve(k).unwrap();
        assert!(ProvisionLedger::open(d.path()).is_err());
        drop(ledger);
        let reopened = ProvisionLedger::open(d.path()).unwrap();
        assert!(reopened.require_clear().is_err());
        assert!(
            reopened
                .reserve(RouteKey {
                    slot: 2,
                    generation: 1
                })
                .is_err()
        );
    }
    #[test]
    fn released_generation_cannot_be_reused() {
        let d = state();
        let ledger = ProvisionLedger::open(d.path()).unwrap();
        let k = RouteKey {
            slot: 1,
            generation: 1,
        };
        let a = ledger.reserve(k).unwrap();
        let scope = ProvisionRecord {
            phase: ProvisionPhase::ScopeCreated,
            scope: Some((1, 2)),
            ..a
        };
        ledger.advance(a, scope).unwrap();
        let ns = ProvisionRecord {
            phase: ProvisionPhase::NamespaceCreated,
            network: Some((3, 4)),
            ..scope
        };
        ledger.advance(scope, ns).unwrap();
        let b = ProvisionRecord {
            phase: ProvisionPhase::Quarantined,
            ..ns
        };
        ledger.advance(ns, b).unwrap();
        let c = ProvisionRecord {
            phase: ProvisionPhase::Releasing,
            ..b
        };
        ledger.advance(b, c).unwrap();
        ledger
            .advance(
                c,
                ProvisionRecord {
                    phase: ProvisionPhase::Released,
                    ..c
                },
            )
            .unwrap();
        ledger.require_clear().unwrap();
        assert!(ledger.reserve(k).is_err());
        assert!(
            ledger
                .reserve(RouteKey {
                    slot: 1,
                    generation: 2
                })
                .is_ok()
        );
    }
    #[test]
    fn corrupted_record_and_symlink_are_not_adopted() {
        let d = state();
        let ledger = ProvisionLedger::open(d.path()).unwrap();
        let k = RouteKey {
            slot: 1,
            generation: 1,
        };
        let record = ledger.reserve(k).unwrap();
        let path = ledger.directory.join(record_name(k));
        let mut bytes = encode(record).unwrap();
        let index = bytes
            .iter()
            .rposition(|b| *b == b'a')
            .unwrap_or(bytes.len() - 4);
        bytes[index] = if bytes[index] == b'a' { b'b' } else { b'a' };
        fs::write(&path, bytes).unwrap();
        assert!(ledger.require_clear().is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/proc/self/stat", &path).unwrap();
        assert!(ledger.require_clear().is_err());
    }
    #[test]
    fn prior_boot_retirement_preserves_high_water_without_resource_mutation() {
        let d = state();
        let ledger = ProvisionLedger::open(d.path()).unwrap();
        let k = RouteKey {
            slot: 2,
            generation: 9,
        };
        let mut record = ledger.reserve(k).unwrap();
        record.boot_id[0] ^= 0x80;
        fs::write(
            ledger.directory.join(record_name(k)),
            encode(record).unwrap(),
        )
        .unwrap();
        ledger.retire_prior_boots().unwrap();
        ledger.require_clear().unwrap();
        assert_eq!(
            ledger.records().unwrap()[0].phase,
            ProvisionPhase::PriorBootRetired
        );
        assert!(ledger.reserve(k).is_err());
    }
    #[test]
    fn bridge_phases_are_one_shot_and_recovery_blocks_readiness() {
        let d = state();
        let ledger = ProvisionLedger::open(d.path()).unwrap();
        let k = RouteKey {
            slot: 9,
            generation: 1,
        };
        let mut current = ledger.reserve(k).unwrap();
        for next in [
            ProvisionRecord {
                phase: ProvisionPhase::ScopeCreated,
                scope: Some((1, 2)),
                ..current
            },
            ProvisionRecord {
                phase: ProvisionPhase::NamespaceCreated,
                scope: Some((1, 2)),
                network: Some((3, 4)),
                ..current
            },
            ProvisionRecord {
                phase: ProvisionPhase::Quarantined,
                scope: Some((1, 2)),
                network: Some((3, 4)),
                ..current
            },
            ProvisionRecord {
                phase: ProvisionPhase::BridgeStarting,
                scope: Some((1, 2)),
                network: Some((3, 4)),
                ..current
            },
            ProvisionRecord {
                phase: ProvisionPhase::BridgeReady,
                scope: Some((1, 2)),
                network: Some((3, 4)),
                ..current
            },
        ] {
            ledger.advance(current, next).unwrap();
            current = next;
        }
        assert!(
            ledger
                .advance(
                    current,
                    ProvisionRecord {
                        phase: ProvisionPhase::BridgeStarting,
                        ..current
                    }
                )
                .is_err()
        );
        drop(ledger);
        let reopened = ProvisionLedger::open(d.path()).unwrap();
        assert_eq!(reopened.records().unwrap(), vec![current]);
        assert!(reopened.require_clear().is_err());
        let next = ProvisionRecord {
            phase: ProvisionPhase::BridgeRevoking,
            ..current
        };
        reopened.advance(current, next).unwrap();
        let releasing = ProvisionRecord {
            phase: ProvisionPhase::Releasing,
            ..next
        };
        reopened.advance(next, releasing).unwrap();
        reopened
            .advance(
                releasing,
                ProvisionRecord {
                    phase: ProvisionPhase::Released,
                    ..releasing
                },
            )
            .unwrap();
        reopened.require_clear().unwrap();
        assert!(reopened.reserve(k).is_err());
    }
}
