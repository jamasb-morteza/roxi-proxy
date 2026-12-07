use crate::{
    adapters::{InstallLock, ensure_directory, sync_dir},
    dto::{
        HISTORY_BYTES, HISTORY_LIMIT, HistorySnapshot, OperationKind, OperationOutcome,
        OperationPhase, OperationRecord, PHASE_LIMIT, PhaseObservation, TransferProgress,
        known_error,
    },
    errors::InstallError,
};
use std::{
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const DIR: &str = "installer-history";
const FILE: &str = "operations.json";

fn validate_existing_path(path: &Path) -> Result<bool, InstallError> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(InstallError::InvalidPaths);
    }
    let uid = rustix::process::geteuid().as_raw();
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component);
        let m = match fs::symlink_metadata(&prefix) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let final_dir = prefix == path;
        let sticky_root = !final_dir && m.uid() == 0 && m.mode() & 0o1000 != 0;
        if !m.is_dir()
            || (m.uid() != uid && (final_dir || m.uid() != 0))
            || (m.mode() & 0o022 != 0 && !sticky_root)
            || (final_dir && m.mode() & 0o7777 != 0o700)
        {
            return Err(InstallError::UnsafeDirectory);
        }
    }
    Ok(true)
}

fn read_snapshot(dir: &Path) -> Result<HistorySnapshot, InstallError> {
    if !validate_existing_path(dir)? {
        return Ok(HistorySnapshot::default());
    }
    let path = dir.join(FILE);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(HistorySnapshot::default()),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(InstallError::InvalidJournal);
    }
    let bytes = roxiproxy_release::adapters::read_bounded(&path, HISTORY_BYTES)
        .map_err(|_| InstallError::InvalidJournal)?;
    let snapshot: HistorySnapshot =
        serde_json::from_slice(&bytes).map_err(|_| InstallError::InvalidJournal)?;
    if !snapshot.valid() {
        return Err(InstallError::InvalidJournal);
    }
    Ok(snapshot)
}

pub fn read_operation_history(state: &Path) -> Result<HistorySnapshot, InstallError> {
    read_snapshot(&state.join(DIR))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(253_402_300_799_999) as u64
}

/// Observational history, not the activation journal or proof of a running process.
pub struct OperationHistory {
    dir: PathBuf,
    snapshot: HistorySnapshot,
    _lock: InstallLock,
    last_transfer_write: Instant,
    healthy: bool,
}
impl OperationHistory {
    pub fn begin(
        state: &Path,
        kind: OperationKind,
        version: Option<String>,
    ) -> Result<Self, InstallError> {
        if rustix::process::geteuid().is_root() {
            return Err(InstallError::RootForbidden);
        }
        let dir = state.join(DIR);
        ensure_directory(&dir)?;
        if !validate_existing_path(&dir)? {
            return Err(InstallError::UnsafeDirectory);
        }
        let lock = InstallLock::acquire(&dir.join("writer.lock"))?;
        let mut snapshot = read_snapshot(&dir)?;
        let id = snapshot
            .records
            .last()
            .map_or(1, |r| r.id.saturating_add(1));
        let at = now_ms();
        snapshot.records.push(OperationRecord {
            id,
            kind,
            version,
            started_at_ms: at,
            updated_at_ms: at,
            outcome: OperationOutcome::Unfinished,
            phases: vec![],
            transfer: None,
            error_code: None,
        });
        if snapshot.records.len() > HISTORY_LIMIT {
            snapshot.records.remove(0);
        }
        let mut history = Self {
            dir,
            snapshot,
            _lock: lock,
            last_transfer_write: Instant::now(),
            healthy: true,
        };
        history.persist()?;
        Ok(history)
    }
    fn persist(&mut self) -> Result<(), InstallError> {
        if !self.snapshot.valid() {
            return Err(InstallError::InvalidJournal);
        }
        let bytes = serde_json::to_vec(&self.snapshot).map_err(|_| InstallError::InvalidJournal)?;
        if bytes.len() as u64 > HISTORY_BYTES {
            return Err(InstallError::InvalidJournal);
        }
        // Do not replace unsafe or corrupt existing snapshots. Caller holds the writer lock.
        read_snapshot(&self.dir)?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".history-")
            .tempfile_in(&self.dir)?;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.dir.join(FILE))
            .map_err(|e| InstallError::Io(e.error))?;
        sync_dir(&self.dir)
    }
    fn current(&mut self) -> &mut OperationRecord {
        self.snapshot
            .records
            .last_mut()
            .expect("history begins with record")
    }
    fn touch(&mut self) -> u64 {
        let r = self.current();
        r.updated_at_ms = r.updated_at_ms.max(now_ms());
        r.updated_at_ms
    }
    fn save_observation(&mut self) {
        if self.healthy && self.persist().is_err() {
            self.healthy = false;
            let _ = writeln!(
                std::io::stderr().lock(),
                "{}",
                serde_json::json!({"history_warning":"HISTORY_UNAVAILABLE"})
            );
        }
    }
    pub fn stage(&mut self, phase: OperationPhase) {
        if self.current().phases.len() >= PHASE_LIMIT {
            return;
        }
        let at = self.touch();
        self.current().phases.push(PhaseObservation {
            at_ms: at,
            stage: phase,
        });
        self.save_observation();
    }
    pub fn transfer(&mut self, event: TransferProgress) {
        if !event.valid() || self.current().kind != OperationKind::Install {
            return;
        }
        let persist = event.complete
            || event.received == 0
            || self.last_transfer_write.elapsed() >= Duration::from_secs(1);
        self.touch();
        self.current().transfer = Some(event);
        if persist {
            self.save_observation();
            self.last_transfer_write = Instant::now();
        }
    }
    pub fn finish(mut self, error: Option<&str>) {
        self.touch();
        let r = self.current();
        r.outcome = if error.is_some() {
            OperationOutcome::Failed
        } else {
            OperationOutcome::Succeeded
        };
        r.error_code = error.map(|e| {
            if known_error(e) {
                e
            } else {
                "UNRECOGNIZED_ERROR"
            }
            .to_owned()
        });
        self.save_observation();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn read_only_missing_history_does_not_create_directory() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("missing");
        assert!(read_operation_history(&state).unwrap().records.is_empty());
        assert!(!state.exists());
    }
    #[test]
    fn durable_bounded_records_and_unfinished_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path();
        for _ in 0..10 {
            let history =
                OperationHistory::begin(state, OperationKind::Repair, Some("0.1.0".into()))
                    .unwrap();
            history.finish(Some("SERVICE_NOT_READY"));
        }
        let mut history =
            OperationHistory::begin(state, OperationKind::Install, Some("0.1.0".into())).unwrap();
        history.stage(OperationPhase::Downloading);
        history.transfer(TransferProgress {
            file: crate::dto::ReleaseFile::Manifest,
            received: 10,
            total: Some(10),
            bytes_per_second: None,
            eta_seconds: None,
            complete: true,
        });
        assert!(matches!(
            OperationHistory::begin(state, OperationKind::Repair, None),
            Err(InstallError::Busy)
        ));
        drop(history); // Simulated interrupted writer; never infer liveness from its snapshot.
        let saved = read_operation_history(state).unwrap();
        assert_eq!(saved.records.len(), 8);
        let last = saved.records.last().unwrap();
        assert_eq!(last.id, 11);
        assert_eq!(last.outcome, OperationOutcome::Unfinished);
        assert!(last.transfer.as_ref().unwrap().complete);
        assert_eq!(
            fs::metadata(state.join(DIR).join(FILE)).unwrap().mode() & 0o7777,
            0o600
        );
    }
    #[test]
    fn unsafe_or_corrupt_history_is_not_overwritten() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path();
        let dir = state.join(DIR);
        ensure_directory(&dir).unwrap();
        let target = root.path().join("foreign");
        fs::write(&target, "private").unwrap();
        std::os::unix::fs::symlink(&target, dir.join(FILE)).unwrap();
        assert!(read_operation_history(state).is_err());
        assert!(OperationHistory::begin(state, OperationKind::Install, None).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "private");
        fs::remove_file(dir.join(FILE)).unwrap();
        fs::write(dir.join(FILE), "bad").unwrap();
        fs::set_permissions(dir.join(FILE), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(OperationHistory::begin(state, OperationKind::Install, None).is_err());
        assert_eq!(fs::read_to_string(dir.join(FILE)).unwrap(), "bad");
    }
}
