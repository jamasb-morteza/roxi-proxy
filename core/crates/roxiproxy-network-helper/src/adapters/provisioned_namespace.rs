//! Provision a private, initially empty and quarantined kernel boundary.
//! No application execution or provider routing is authorized by this API.
use super::{
    host_attestation::{
        CGROUP2_MAGIC, PinnedNetwork, boot_id, identity, mapped_parent_uid, ns_identity,
        require_host_controller, trusted_directory, verify_original_process,
    },
    namespace_anchor::AnchorLocation,
    provision_ledger::{ProvisionLedger, private_directory},
};
use crate::{
    contracts::BackendError,
    models::{ProvisionPhase, ProvisionRecord, RouteAssociation, RouteKey, RouteSpec},
};
use ring::digest::{SHA256, digest};
use std::{
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct Keeper(Child);
impl Drop for Keeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A non-cloneable lease; dropping it kills the inert keeper but deliberately
/// leaves incomplete durable state for reconciliation. Only release() retires
/// the reservation, and only after verifying the exact cgroup is empty.
pub struct ProvisionedNamespace {
    state: PathBuf,
    fixture: bool,
    ledger: ProvisionLedger,
    record: ProvisionRecord,
    scope_path: PathBuf,
    scope: File,
    network: PinnedNetwork,
    keeper: Keeper,
    marker: String,
    anchor: Option<AnchorLocation>,
}

pub(crate) fn scope_path(parent: &Path, key: RouteKey) -> PathBuf {
    parent.join(format!("roxiproxy-{}-{}.scope", key.slot, key.generation))
}
pub(crate) fn cgroup_identity(file: &File) -> Result<(u64, u64), BackendError> {
    if rustix::fs::fstatfs(file).map_err(|_| BackendError)?.f_type as u64 != CGROUP2_MAGIC {
        return Err(BackendError);
    }
    let m = file.metadata().map_err(|_| BackendError)?;
    if !m.is_dir() || m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o022 != 0 {
        return Err(BackendError);
    }
    identity(file)
}
pub(crate) fn scope_empty(path: &Path) -> Result<bool, BackendError> {
    let events = fs::read_to_string(path.join("cgroup.events")).map_err(|_| BackendError)?;
    let fields: Vec<_> = events
        .lines()
        .filter_map(|line| line.strip_prefix("populated "))
        .collect();
    match fields.as_slice() {
        ["0"] => Ok(true),
        ["1"] => Ok(false),
        _ => Err(BackendError),
    }
}
pub(crate) fn check_scope(
    path: &Path,
    file: &File,
    expected: (u64, u64),
) -> Result<(), BackendError> {
    if fs::canonicalize(path).map_err(|_| BackendError)? != path
        || cgroup_identity(file)? != expected
        || cgroup_identity(&File::open(path).map_err(|_| BackendError)?)? != expected
    {
        return Err(BackendError);
    }
    Ok(())
}
pub(crate) fn provision_marker(record: ProvisionRecord) -> String {
    let input = format!(
        "roxiproxy-provision-v1:{}:{}:{}:{:?}:{:?}",
        record.key.slot,
        record.key.generation,
        hex::encode(record.boot_id),
        record.scope,
        record.network
    );
    let bytes = digest(&SHA256, input.as_bytes());
    format!("rp1-{}", hex::encode(&bytes.as_ref()[..16]))
}

impl ProvisionedNamespace {
    /// Trusted root caller only. The dedicated slice must already exist and
    /// be root-owned. The status-only systemd service never invokes this.
    pub fn provision(state: &Path, key: RouteKey) -> Result<Self, BackendError> {
        require_host_controller()?;
        trusted_directory(state)?;
        let parent = Path::new("/sys/fs/cgroup/roxiproxy.slice");
        trusted_directory(parent)?;
        Self::provision_in_mode(
            state,
            parent,
            key,
            Some(ns_identity(Path::new("/proc/1/ns/net"))?),
            Some(false),
        )
    }

    /// QA only: use a disposable systemd delegated scope, never a host slice.
    pub fn provision_bridge_fixture(state: &Path, key: RouteKey) -> Result<Self, BackendError> {
        Self::provision_in(state, &Self::fixture_parent()?, key, None)
    }

    pub fn recover_bridge_fixture(state: &Path, key: RouteKey) -> Result<(), BackendError> {
        Self::recover_in(state, &Self::fixture_parent()?, key)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn provision_anchored_fixture(
        state: &Path,
        key: RouteKey,
    ) -> Result<Self, BackendError> {
        Self::provision_in_mode(state, &Self::fixture_parent()?, key, None, Some(true))
    }

    pub(crate) fn fixture_parent() -> Result<PathBuf, BackendError> {
        crate::actions::native_fixture_launcher::check_fixture_context()?;
        let raw = fs::read_to_string("/proc/self/cgroup").map_err(|_| BackendError)?;
        let parent = PathBuf::from("/sys/fs/cgroup")
            .join(raw.trim().strip_prefix("0::/").ok_or(BackendError)?);
        let name = parent
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or(BackendError)?;
        if !name.starts_with("run-") || !name.ends_with(".scope") {
            return Err(BackendError);
        }
        Ok(parent)
    }

    pub(crate) fn begin_fixture_bridge(&mut self) -> Result<(), BackendError> {
        self.verify_fixture_boundary()?;
        if self.record.phase != ProvisionPhase::Quarantined {
            return Err(BackendError);
        }
        self.advance_fixture_phase(ProvisionPhase::BridgeStarting)
    }

    pub(crate) fn mark_fixture_bridge_ready(&mut self) -> Result<(), BackendError> {
        self.verify_fixture_boundary()?;
        self.advance_fixture_phase(ProvisionPhase::BridgeReady)
    }

    /// The bridge has been prepared, not authorized by the provider. The
    /// daemon owns authentication and actual forwarding. No secret is logged.
    fn advance_fixture_phase(&mut self, phase: ProvisionPhase) -> Result<(), BackendError> {
        let next = ProvisionRecord {
            phase,
            ..self.record
        };
        self.ledger.advance(self.record, next)?;
        self.record = next;
        Ok(())
    }

    pub fn begin_fixture_revocation(&mut self) -> Result<(), BackendError> {
        self.verify_fixture_boundary()?;
        self.advance_fixture_phase(ProvisionPhase::BridgeRevoking)
    }

    pub(crate) fn fixture_namespace_target(&self) -> Result<String, BackendError> {
        use std::os::fd::AsRawFd;
        self.verify_fixture_boundary()?;
        Ok(format!(
            "--net=/proc/{}/fd/{}",
            std::process::id(),
            self.network.file.as_raw_fd()
        ))
    }

    pub(crate) fn verify_fixture_boundary(&self) -> Result<(), BackendError> {
        crate::actions::native_fixture_launcher::check_fixture_context()?;
        if !matches!(
            self.record.phase,
            ProvisionPhase::Quarantined
                | ProvisionPhase::BridgeStarting
                | ProvisionPhase::BridgeReady
                | ProvisionPhase::BridgeRevoking
        ) || self.scope_path.parent() != Some(Self::fixture_parent()?.as_path())
        {
            return Err(BackendError);
        }
        check_scope(
            &self.scope_path,
            &self.scope,
            self.record.scope.ok_or(BackendError)?,
        )?;
        self.network.verify()?;
        if let Some(anchor) = &self.anchor {
            anchor.open(
                self.record.anchor.ok_or(BackendError)?,
                self.record.network.ok_or(BackendError)?,
            )?;
        }
        self.network.quarantine(&self.marker)
    }

    /// The wrapper is our newly spawned, unreaped child, held at a trusted
    /// entry gate before it can create the PID namespace or run any payload.
    pub(crate) fn attach_fixture_wrapper(&self, wrapper: &Child) -> Result<(), BackendError> {
        self.verify_fixture_boundary()?;
        let pid = wrapper.id();
        let status = fs::read_to_string(format!("/proc/{pid}/status")).map_err(|_| BackendError)?;
        let parent = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .ok_or(BackendError)?
            .trim();
        if parent != std::process::id().to_string() {
            return Err(BackendError);
        }
        fs::write(self.scope_path.join("cgroup.procs"), pid.to_string())
            .map_err(|_| BackendError)?;
        self.verify_fixture_membership(pid)
    }

    pub(crate) fn verify_fixture_membership(&self, pid: u32) -> Result<(), BackendError> {
        check_scope(
            &self.scope_path,
            &self.scope,
            self.record.scope.ok_or(BackendError)?,
        )?;
        let expected = self
            .scope_path
            .strip_prefix("/sys/fs/cgroup")
            .map_err(|_| BackendError)?;
        if fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .map_err(|_| BackendError)?
            .trim()
            != format!("0::/{}", expected.display())
        {
            return Err(BackendError);
        }
        Ok(())
    }

    pub(crate) fn verify_fixture_peer(&self, pid: u32) -> Result<(), BackendError> {
        self.verify_fixture_boundary()?;
        self.verify_fixture_membership(pid)?;
        if ns_identity(Path::new(&format!("/proc/{pid}/ns/net")))?
            != self.record.network.ok_or(BackendError)?
        {
            return Err(BackendError);
        }
        Ok(())
    }

    fn provision_in(
        state: &Path,
        parent: &Path,
        key: RouteKey,
        initial: Option<(u64, u64)>,
    ) -> Result<Self, BackendError> {
        Self::provision_in_mode(state, parent, key, initial, None)
    }

    // Some(false): trusted host anchor; Some(true): isolated QA anchor.
    // Existing fixed bridge fixtures retain their descriptor-only boundary.
    fn provision_in_mode(
        state: &Path,
        parent: &Path,
        key: RouteKey,
        initial: Option<(u64, u64)>,
        anchored: Option<bool>,
    ) -> Result<Self, BackendError> {
        private_directory(state)?;
        if let Some(fixture) = anchored {
            AnchorLocation::preflight(state, fixture)?;
        }
        let parent_fd = File::open(parent).map_err(|_| BackendError)?;
        let parent_id = cgroup_identity(&parent_fd)?;
        check_scope(parent, &parent_fd, parent_id)?;
        let ledger = ProvisionLedger::open(state)?;
        // A durable reservation precedes every kernel creation. Collisions
        // are never adopted or deleted, even if a pathname looks familiar.
        let record = ledger.reserve(key)?;
        AnchorLocation::require_absent(state, record)?;
        let scope_path = scope_path(parent, key);
        check_scope(parent, &parent_fd, parent_id)?;
        fs::create_dir(&scope_path).map_err(|_| BackendError)?;
        let scope = File::open(&scope_path).map_err(|_| BackendError)?;
        let scope_id = cgroup_identity(&scope)?;
        check_scope(&scope_path, &scope, scope_id)?;
        if !scope_empty(&scope_path)? {
            return Err(BackendError);
        }
        let created = ProvisionRecord {
            phase: ProvisionPhase::ScopeCreated,
            scope: Some(scope_id),
            ..record
        };
        ledger.advance(record, created)?;
        let record = created;

        // A fixed non-forking keeper creates an initially disconnected
        // network namespace. The fixed shell only verifies the parent-death
        // setup race; no user-controlled script, command or executable.
        let mut keeper=Keeper(Command::new("/usr/bin/setpriv")
            .args(["--pdeathsig","KILL","--no-new-privs","/usr/bin/bash","-c",
                "test \"$PPID\" = \"$1\" || exit 1; exec /usr/bin/unshare --net /usr/bin/setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs /usr/bin/sleep infinity",
                "roxiproxy-keeper"])
            .arg(std::process::id().to_string())
            .env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().map_err(|_|BackendError)?);
        let pid = keeper.0.id();
        let outer = ns_identity(Path::new("/proc/self/ns/net"))?;
        let mut forbidden = vec![outer];
        forbidden.extend(initial);
        let deadline = Instant::now() + Duration::from_secs(3);
        let network = loop {
            if keeper.0.try_wait().map_err(|_| BackendError)?.is_some()
                || Instant::now() >= deadline
            {
                return Err(BackendError);
            }
            if let Ok(file) = File::open(format!("/proc/{pid}/ns/net")) {
                let id = identity(&file)?;
                if !forbidden.contains(&id) {
                    break PinnedNetwork::capture(file, id, &forbidden)?;
                }
            }
            thread::sleep(Duration::from_millis(10));
        };
        let created = ProvisionRecord {
            phase: ProvisionPhase::NamespaceCreated,
            network: Some(identity(&network.file)?),
            ..record
        };
        ledger.advance(record, created)?;
        let record = created;
        // Do not publish readiness during the transient privileged exec.
        loop {
            if keeper.0.try_wait().map_err(|_| BackendError)?.is_some()
                || Instant::now() >= deadline
            {
                return Err(BackendError);
            }
            if fs::read_link(format!("/proc/{pid}/exe")).ok().as_deref()
                == Some(Path::new("/usr/bin/sleep"))
            {
                let status =
                    fs::read_to_string(format!("/proc/{pid}/status")).map_err(|_| BackendError)?;
                let field = |name: &str| {
                    status
                        .lines()
                        .find_map(|line| line.strip_prefix(name))
                        .map(str::trim)
                };
                if field("NoNewPrivs:") != Some("1")
                    || ["CapEff:", "CapPrm:", "CapBnd:", "CapInh:", "CapAmb:"]
                        .iter()
                        .any(|name| {
                            field(name).and_then(|value| u64::from_str_radix(value, 16).ok())
                                != Some(0)
                        })
                {
                    return Err(BackendError);
                }
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        // No app launch occurs. Move only our own unreaped child; it cannot
        // be reused as a PID while this Child handle has not been reaped.
        check_scope(&scope_path, &scope, scope_id)?;
        fs::write(scope_path.join("cgroup.procs"), pid.to_string()).map_err(|_| BackendError)?;
        let expected = scope_path
            .strip_prefix("/sys/fs/cgroup")
            .map_err(|_| BackendError)?;
        let membership =
            fs::read_to_string(format!("/proc/{pid}/cgroup")).map_err(|_| BackendError)?;
        if membership.trim() != format!("0::/{}", expected.display()) || scope_empty(&scope_path)? {
            return Err(BackendError);
        }
        let links = network.command("/usr/bin/ip", &["-j", "link", "show"], None)?;
        if !links.status.success() {
            return Err(BackendError);
        }
        let links: serde_json::Value =
            serde_json::from_slice(&links.stdout).map_err(|_| BackendError)?;
        if links
            .as_array()
            .is_none_or(|a| a.len() != 1 || a[0]["ifname"] != "lo")
        {
            return Err(BackendError);
        }
        let marker = provision_marker(record);
        network.quarantine(&marker)?;
        let mut record = record;
        let anchor = if let Some(fixture) = anchored {
            let location = AnchorLocation::new(state, record, fixture)?;
            let prepared = ProvisionRecord {
                phase: ProvisionPhase::AnchorPrepared,
                anchor: Some(location.prepare()?),
                ..record
            };
            ledger.advance(record, prepared)?;
            record = prepared;
            let mounted = ProvisionRecord {
                phase: ProvisionPhase::AnchorMounted,
                anchor: Some(location.attach(
                    prepared.anchor.ok_or(BackendError)?,
                    &network,
                    prepared.network.ok_or(BackendError)?,
                )?),
                ..record
            };
            ledger.advance(record, mounted)?;
            record = mounted;
            Some(location)
        } else {
            None
        };
        let updated = ProvisionRecord {
            phase: ProvisionPhase::Quarantined,
            scope: Some(scope_id),
            network: Some(identity(&network.file)?),
            ..record
        };
        ledger.advance(record, updated)?;
        Ok(Self {
            state: state.to_path_buf(),
            fixture: anchored != Some(false),
            ledger,
            record: updated,
            scope_path,
            scope,
            network,
            keeper,
            marker,
            anchor,
        })
    }

    /// Bind an already anchored, quarantined scope to one exact `RouteSpec`.
    /// This records one-shot attested association only; no IP route or host
    /// link is installed and no application executable is authorized.
    pub fn associate_route(
        &mut self,
        spec: RouteSpec,
        allowed_uid: u32,
    ) -> Result<(), BackendError> {
        if self.record.phase != ProvisionPhase::Quarantined
            || self.record.route_association.is_some()
        {
            return Err(BackendError);
        }
        let anchor = self.anchor.as_ref().ok_or(BackendError)?;
        let anchor_id = self.record.anchor.ok_or(BackendError)?;
        if anchor_id.mount.is_none()
            || allowed_uid == 0
            || allowed_uid == u32::MAX
            || spec.owner.peer.uid != allowed_uid
        {
            return Err(BackendError);
        }
        if self.fixture {
            crate::actions::native_fixture_launcher::check_fixture_context()?;
            private_directory(&self.state)?;
            if allowed_uid != mapped_parent_uid()? {
                return Err(BackendError);
            }
        } else {
            require_host_controller()?;
            trusted_directory(&self.state)?;
        }
        let scope_id = self.record.scope.ok_or(BackendError)?;
        let net_id = self.record.network.ok_or(BackendError)?;
        if spec.key != self.record.key
            || spec.owner.boot_id != self.record.boot_id
            || spec.owner.boot_id != boot_id()?
            || (spec.owner.scope_device, spec.owner.scope_inode) != scope_id
            || (spec.owner.net_device, spec.owner.net_inode) != net_id
            || spec.owner.peer.pid == 0
            || spec.owner.start_ticks == 0
            || spec.owner.user_inode == 0
            || spec.revisions.application == 0
            || spec.revisions.profile == 0
            || spec.revisions.group == Some(0)
        {
            return Err(BackendError);
        }
        check_scope(&self.scope_path, &self.scope, scope_id)?;
        self.network.verify()?;
        anchor.open(anchor_id, net_id)?;
        self.network.quarantine(&self.marker)?;
        verify_original_process(&spec, &self.scope_path, self.fixture)?;
        let next = ProvisionRecord {
            phase: ProvisionPhase::RouteAssociated,
            route_association: Some(RouteAssociation {
                owner: spec.owner,
                revisions: spec.revisions,
            }),
            ..self.record
        };
        self.ledger.advance(self.record, next)?;
        self.record = next;
        Ok(())
    }

    /// Recover a known empty scope created by this inert provisioner. No
    /// general application or active route recovery is granted by this API.
    pub fn recover_abandoned(state: &Path, key: RouteKey) -> Result<(), BackendError> {
        require_host_controller()?;
        trusted_directory(state)?;
        let parent = Path::new("/sys/fs/cgroup/roxiproxy.slice");
        trusted_directory(parent)?;
        Self::recover_in(state, parent, key)
    }

    fn recover_in(state: &Path, parent: &Path, key: RouteKey) -> Result<(), BackendError> {
        let ledger = ProvisionLedger::open(state)?;
        let mut record = ledger
            .records()?
            .into_iter()
            .find(|r| r.key == key)
            .ok_or(BackendError)?;
        if record.route_association.is_some() {
            return Err(BackendError);
        }
        if record.phase == ProvisionPhase::Released
            && record.boot_id == super::host_attestation::boot_id()?
        {
            AnchorLocation::require_absent(state, record)?;
            return match fs::symlink_metadata(scope_path(parent, key)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                _ => Err(BackendError),
            };
        }
        if record.boot_id != super::host_attestation::boot_id()?
            || !matches!(
                record.phase,
                ProvisionPhase::ScopeCreated
                    | ProvisionPhase::NamespaceCreated
                    | ProvisionPhase::AnchorPrepared
                    | ProvisionPhase::AnchorMounted
                    | ProvisionPhase::Quarantined
                    | ProvisionPhase::BridgeStarting
                    | ProvisionPhase::BridgeReady
                    | ProvisionPhase::BridgeRevoking
                    | ProvisionPhase::Releasing
            )
        {
            return Err(BackendError);
        }
        let expected = record.scope.ok_or(BackendError)?;
        let parent_fd = File::open(parent).map_err(|_| BackendError)?;
        check_scope(parent, &parent_fd, cgroup_identity(&parent_fd)?)?;
        let path = scope_path(parent, key);
        let scope = match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => Some(File::open(&path).map_err(|_| BackendError)?),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && record.phase == ProvisionPhase::Releasing =>
            {
                None
            }
            _ => return Err(BackendError),
        };
        if let Some(scope) = scope.as_ref() {
            check_scope(&path, scope, expected)?;
            if !scope_empty(&path)? {
                return Err(BackendError);
            }
        }
        let anchor = if record.anchor.is_some() {
            Some(AnchorLocation::new(
                state,
                record,
                parent != Path::new("/sys/fs/cgroup/roxiproxy.slice"),
            )?)
        } else {
            AnchorLocation::require_absent(state, record)?;
            None
        };
        if record.phase != ProvisionPhase::Releasing {
            let next = ProvisionRecord {
                phase: ProvisionPhase::Releasing,
                ..record
            };
            ledger.advance(record, next)?;
            record = next;
        }
        if let Some(anchor) = anchor {
            anchor.remove(
                record.anchor.ok_or(BackendError)?,
                record.network.ok_or(BackendError)?,
                &provision_marker(record),
            )?;
        }
        if let Some(scope) = scope.as_ref() {
            check_scope(&path, scope, expected)?;
            if !scope_empty(&path)? {
                return Err(BackendError);
            }
            fs::remove_dir(&path).map_err(|_| BackendError)?;
        }
        ledger.advance(
            record,
            ProvisionRecord {
                phase: ProvisionPhase::Released,
                ..record
            },
        )
    }

    pub fn record(&self) -> ProvisionRecord {
        self.record
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn scope_path_ref(&self) -> &Path {
        &self.scope_path
    }

    pub(crate) fn network_file(&self) -> &File {
        &self.network.file
    }

    pub(crate) fn keeper_pid(&self) -> u32 {
        self.keeper.0.id()
    }

    /// Retire only the inert namespace keeper after `RouteAssociated`, keep the
    /// durable nsfs anchor mounted and quarantined, and release the ledger lock
    /// so `AnchoredRouteBackend` can take over route lifecycle management.
    pub fn into_route_handover(mut self) -> Result<ProvisionRecord, BackendError> {
        if self.record.phase != ProvisionPhase::RouteAssociated {
            return Err(BackendError);
        }
        let anchor = self.anchor.as_ref().ok_or(BackendError)?;
        let anchor_id = self.record.anchor.ok_or(BackendError)?;
        if anchor_id.mount.is_none() {
            return Err(BackendError);
        }
        if self.fixture {
            crate::actions::native_fixture_launcher::check_fixture_context()?;
            private_directory(&self.state)?;
        } else {
            require_host_controller()?;
            trusted_directory(&self.state)?;
        }
        let scope_id = self.record.scope.ok_or(BackendError)?;
        let net_id = self.record.network.ok_or(BackendError)?;
        check_scope(&self.scope_path, &self.scope, scope_id)?;
        self.network.verify()?;
        anchor.open(anchor_id, net_id)?;
        self.network.quarantine(&self.marker)?;
        if self
            .keeper
            .0
            .try_wait()
            .map_err(|_| BackendError)?
            .is_none()
        {
            self.keeper.0.kill().map_err(|_| BackendError)?;
            self.keeper.0.wait().map_err(|_| BackendError)?;
        }
        let record = self.record;
        drop(self);
        Ok(record)
    }

    /// Explicit teardown, not a best-effort deletion on Drop.
    pub fn release(mut self) -> Result<(), BackendError> {
        let _journal = if self.record.route_association.is_some() {
            let journal =
                crate::actions::OwnershipJournal::open(&self.state).map_err(|_| BackendError)?;
            if journal.has_slot_entry(self.record.key.slot)
                || journal
                    .slot_generation(self.record.key.slot)
                    .is_some_and(|high| high > self.record.key.generation)
            {
                return Err(BackendError);
            }
            Some(journal)
        } else {
            None
        };
        let id = self.record.scope.ok_or(BackendError)?;
        check_scope(&self.scope_path, &self.scope, id)?;
        self.network.quarantine(&self.marker)?;
        if let Some(anchor) = &self.anchor {
            anchor.open(
                self.record.anchor.ok_or(BackendError)?,
                self.record.network.ok_or(BackendError)?,
            )?;
        }
        let next = ProvisionRecord {
            phase: ProvisionPhase::Releasing,
            ..self.record
        };
        self.ledger.advance(self.record, next)?;
        self.record = next;
        if self
            .keeper
            .0
            .try_wait()
            .map_err(|_| BackendError)?
            .is_none()
        {
            self.keeper.0.kill().map_err(|_| BackendError)?;
            self.keeper.0.wait().map_err(|_| BackendError)?;
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while !scope_empty(&self.scope_path)? {
            if Instant::now() >= deadline {
                return Err(BackendError);
            }
            thread::sleep(Duration::from_millis(10));
        }
        check_scope(&self.scope_path, &self.scope, id)?;
        if let Some(anchor) = &self.anchor {
            anchor.remove(
                self.record.anchor.ok_or(BackendError)?,
                self.record.network.ok_or(BackendError)?,
                &self.marker,
            )?;
        }
        // Never recursively remove a scope or kill unknown members.
        fs::remove_dir(&self.scope_path).map_err(|_| BackendError)?;
        self.ledger.advance(
            self.record,
            ProvisionRecord {
                phase: ProvisionPhase::Released,
                ..self.record
            },
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    #[ignore = "requires isolated mapped user/network namespace and delegated cgroup v2 scope"]
    fn actual_provision_quarantine_release_and_collision() {
        crate::actions::native_fixture_launcher::check_fixture_context().unwrap();
        let raw = fs::read_to_string("/proc/self/cgroup").unwrap();
        let parent = PathBuf::from("/sys/fs/cgroup").join(raw.trim().strip_prefix("0::/").unwrap());
        assert!(
            parent
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("run-")
        );
        assert!(
            parent
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".scope")
        );
        let state = tempfile::tempdir().unwrap();
        fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let key = RouteKey {
            slot: 1,
            generation: 1,
        };
        let provision =
            ProvisionedNamespace::provision_in(state.path(), &parent, key, None).unwrap();
        assert_eq!(provision.record().phase, ProvisionPhase::Quarantined);
        assert!(!scope_empty(&provision.scope_path).unwrap());
        assert!(ProvisionLedger::open(state.path()).is_err());
        let path = provision.scope_path.clone();
        let network_id = provision.record().network.unwrap();
        assert_ne!(
            network_id,
            ns_identity(Path::new("/proc/self/ns/net")).unwrap()
        );
        provision.release().unwrap();
        assert!(!path.exists());
        let ledger = ProvisionLedger::open(state.path()).unwrap();
        ledger.require_clear().unwrap();
        drop(ledger);
        assert!(ProvisionedNamespace::provision_in(state.path(), &parent, key, None).is_err());
        // A live foreign member must never be killed by abandoned recovery.
        let abandoned_key = RouteKey {
            slot: 1,
            generation: 2,
        };
        let abandoned =
            ProvisionedNamespace::provision_in(state.path(), &parent, abandoned_key, None).unwrap();
        let abandoned_path = abandoned.scope_path.clone();
        let owned_id = abandoned.record().scope.unwrap();
        drop(abandoned);
        let deadline = Instant::now() + Duration::from_secs(3);
        while !scope_empty(&abandoned_path).unwrap() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        let mut unrelated = Keeper(Command::new("/usr/bin/sleep").arg("60").spawn().unwrap());
        fs::write(
            abandoned_path.join("cgroup.procs"),
            unrelated.0.id().to_string(),
        )
        .unwrap();
        assert!(ProvisionedNamespace::recover_in(state.path(), &parent, abandoned_key).is_err());
        assert!(unrelated.0.try_wait().unwrap().is_none());
        assert_eq!(
            cgroup_identity(&File::open(&abandoned_path).unwrap()).unwrap(),
            owned_id
        );
        unrelated.0.kill().unwrap();
        unrelated.0.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !scope_empty(&abandoned_path).unwrap() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        ProvisionedNamespace::recover_in(state.path(), &parent, abandoned_key).unwrap();
        assert!(!abandoned_path.exists());
        let key = RouteKey {
            slot: 1,
            generation: 3,
        };
        let foreign = scope_path(&parent, key);
        fs::create_dir(&foreign).unwrap();
        let before = fs::metadata(&foreign).unwrap().ino();
        assert!(ProvisionedNamespace::provision_in(state.path(), &parent, key, None).is_err());
        assert_eq!(fs::metadata(&foreign).unwrap().ino(), before);
        fs::remove_dir(foreign).unwrap();
        let ledger = ProvisionLedger::open(state.path()).unwrap();
        assert!(ledger.require_clear().is_err());
    }
    #[test]
    #[ignore = "requires isolated mapped user/network/mount namespace and delegated cgroup v2 scope"]
    fn actual_durable_anchor_survives_controller_sigkill() {
        crate::actions::native_fixture_launcher::check_fixture_context().unwrap();
        let parent = ProvisionedNamespace::fixture_parent().unwrap();
        let key = RouteKey {
            slot: 31,
            generation: 1,
        };
        if let Some(state) = std::env::var_os("ROXI_QA_ANCHOR_CRASH_STATE") {
            let state = PathBuf::from(state);
            let lease =
                ProvisionedNamespace::provision_in_mode(&state, &parent, key, None, Some(true))
                    .unwrap();
            assert_eq!(lease.record().phase, ProvisionPhase::Quarantined);
            assert!(lease.record().anchor.unwrap().mount.is_some());
            fs::write(state.join("qa-ready"), b"ready").unwrap();
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
        let state = tempfile::tempdir().unwrap();
        fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
        AnchorLocation::preflight(state.path(), true).unwrap();
        // Explicit ordinary release.
        let released_key = RouteKey {
            slot: 32,
            generation: 1,
        };
        let released = ProvisionedNamespace::provision_in_mode(
            state.path(),
            &parent,
            released_key,
            None,
            Some(true),
        )
        .unwrap();
        let rec = released.record();
        let anchor = AnchorLocation::new(state.path(), rec, true).unwrap();
        anchor
            .open(rec.anchor.unwrap(), rec.network.unwrap())
            .unwrap();
        released.release().unwrap();
        AnchorLocation::require_absent(state.path(), rec).unwrap();
        ProvisionedNamespace::recover_in(state.path(), &parent, released_key).unwrap();
        // Use another slot to avoid replaying a retired generation.
        let mut controller=Keeper(Command::new(std::env::current_exe().unwrap())
            .args(["--exact","adapters::provisioned_namespace::tests::actual_durable_anchor_survives_controller_sigkill","--ignored","--nocapture"])
            .env("ROXI_QA_ANCHOR_CRASH_STATE",state.path()).stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(8);
        while !state.path().join("qa-ready").exists() {
            assert!(Instant::now() < deadline && controller.0.try_wait().unwrap().is_none());
            thread::sleep(Duration::from_millis(10));
        }
        controller.0.kill().unwrap();
        controller.0.wait().unwrap();
        let path = scope_path(&parent, key);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !scope_empty(&path).unwrap() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        let ledger = ProvisionLedger::open(state.path()).unwrap();
        let rec = ledger
            .records()
            .unwrap()
            .into_iter()
            .find(|r| r.key == key)
            .unwrap();
        assert_eq!(rec.phase, ProvisionPhase::Quarantined);
        assert!(ledger.require_clear().is_err());
        let anchor = AnchorLocation::new(state.path(), rec, true).unwrap();
        let a = rec.anchor.unwrap();
        let net = anchor.open(a, rec.network.unwrap()).unwrap();
        net.quarantine(&provision_marker(rec)).unwrap();
        // A changed unique mount ID cannot authorize opening or removal.
        let wrong = crate::models::AnchorIdentity {
            mount: Some(a.mount.unwrap() + 1),
            ..a
        };
        assert!(anchor.open(wrong, rec.network.unwrap()).is_err());
        // Crash after the mount syscall but before its identity was durable.
        // Do not adopt the mounted namespace by pathname or inode alone.
        let uncertain = crate::models::AnchorIdentity { mount: None, ..a };
        assert!(
            anchor
                .remove(uncertain, rec.network.unwrap(), &provision_marker(rec))
                .is_err()
        );
        anchor.open(a, rec.network.unwrap()).unwrap();

        assert!(
            anchor
                .remove(wrong, rec.network.unwrap(), &provision_marker(rec))
                .is_err()
        );
        // A live unrelated member prevents any cleanup.
        let mut unrelated = Keeper(Command::new("/usr/bin/sleep").arg("30").spawn().unwrap());
        fs::write(path.join("cgroup.procs"), unrelated.0.id().to_string()).unwrap();
        drop(ledger);
        assert!(ProvisionedNamespace::recover_in(state.path(), &parent, key).is_err());
        assert!(unrelated.0.try_wait().unwrap().is_none());
        anchor.open(a, rec.network.unwrap()).unwrap();
        unrelated.0.kill().unwrap();
        unrelated.0.wait().unwrap();
        drop(net);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !scope_empty(&path).unwrap() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        ProvisionedNamespace::recover_in(state.path(), &parent, key).unwrap();
        assert!(!path.exists());
        AnchorLocation::require_absent(state.path(), rec).unwrap();
        let ledger = ProvisionLedger::open(state.path()).unwrap();
        ledger.require_clear().unwrap();
        assert!(ledger.reserve(key).is_err());
        drop(ledger);
        ProvisionedNamespace::recover_in(state.path(), &parent, key).unwrap();
        println!(
            "durable nsfs identity survived actual controller SIGKILL; unrelated member and wrong mount rejected; empty scope recovered"
        );
    }

    #[test]
    #[ignore = "requires isolated mapped user/network namespace and delegated cgroup v2 scope"]
    fn actual_provision_supervisor_sigkill_recovery() {
        crate::actions::native_fixture_launcher::check_fixture_context().unwrap();
        let raw = fs::read_to_string("/proc/self/cgroup").unwrap();
        let parent = PathBuf::from("/sys/fs/cgroup").join(raw.trim().strip_prefix("0::/").unwrap());
        assert!(
            parent
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("run-")
        );
        assert!(
            parent
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".scope")
        );
        let key = RouteKey {
            slot: 2,
            generation: 1,
        };
        if let Some(state) = std::env::var_os("ROXI_QA_PROVISION_CRASH_STATE") {
            let state = PathBuf::from(state);
            let _lease = ProvisionedNamespace::provision_in(&state, &parent, key, None).unwrap();
            fs::write(state.join("qa-ready"), b"ready").unwrap();
            // The outer test kills this controller without invoking Drop.
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
        let state = tempfile::tempdir().unwrap();
        fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut controller=Keeper(Command::new(std::env::current_exe().unwrap())
            .args(["--exact","adapters::provisioned_namespace::tests::actual_provision_supervisor_sigkill_recovery","--ignored","--nocapture"])
            .env("ROXI_QA_PROVISION_CRASH_STATE",state.path())
            .stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !state.path().join("qa-ready").exists() {
            assert!(Instant::now() < deadline && controller.0.try_wait().unwrap().is_none());
            thread::sleep(Duration::from_millis(10));
        }
        let path = scope_path(&parent, key);
        assert!(!scope_empty(&path).unwrap());
        assert!(ProvisionLedger::open(state.path()).is_err());
        controller.0.kill().unwrap();
        controller.0.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !scope_empty(&path).unwrap() {
            assert!(
                Instant::now() < deadline,
                "keeper survived controller SIGKILL"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let ledger = ProvisionLedger::open(state.path()).unwrap();
        assert!(ledger.require_clear().is_err());
        drop(ledger);
        ProvisionedNamespace::recover_in(state.path(), &parent, key).unwrap();
        assert!(!path.exists());
        let ledger = ProvisionLedger::open(state.path()).unwrap();
        ledger.require_clear().unwrap();
        assert!(ledger.reserve(key).is_err());
    }
}
