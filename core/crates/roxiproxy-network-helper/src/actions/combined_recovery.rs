//! Combined fail-closed recovery across ProvisionLedger and OwnershipJournal.
//! Only unactivated or empty associated scopes, or retired prior-boot records,
//! may be released; unresolved same-boot route entries stay blocked.
use super::ownership_journal::{JournalIntent, OwnershipJournal};
use crate::{
    adapters::{
        host_attestation::{
            HostScope, boot_id, mapped_parent_uid, require_host_controller, trusted_directory,
        },
        namespace_anchor::AnchorLocation,
        provision_ledger::{ProvisionLedger, private_directory},
        provisioned_namespace::{
            ProvisionedNamespace, cgroup_identity, check_scope, provision_marker, scope_empty,
            scope_path,
        },
    },
    contracts::BackendError,
    dto::{CombinedRecoveryRequest, CombinedRecoveryStatus},
    models::{ProvisionPhase, ProvisionRecord},
};
use std::{
    fs::{self, File},
    path::Path,
};

pub fn recover_associated_scope(
    state: &Path,
    request: CombinedRecoveryRequest,
) -> Result<CombinedRecoveryStatus, BackendError> {
    require_host_controller()?;
    trusted_directory(state)?;
    let parent = Path::new("/sys/fs/cgroup/roxiproxy.slice");
    trusted_directory(parent)?;
    recover_associated_scope_in(state, parent, request, false)
}

pub fn recover_associated_scope_fixture(
    state: &Path,
    request: CombinedRecoveryRequest,
) -> Result<CombinedRecoveryStatus, BackendError> {
    super::native_fixture_launcher::check_fixture_context()?;
    private_directory(state)?;
    if request.allowed_uid == 0
        || request.allowed_uid == u32::MAX
        || request.allowed_uid != mapped_parent_uid()?
    {
        return Err(BackendError);
    }
    let parent = ProvisionedNamespace::fixture_parent()?;
    recover_associated_scope_in(state, &parent, request, true)
}

fn recover_associated_scope_in(
    state: &Path,
    parent: &Path,
    request: CombinedRecoveryRequest,
    fixture: bool,
) -> Result<CombinedRecoveryStatus, BackendError> {
    if request.allowed_uid == 0
        || request.allowed_uid == u32::MAX
        || request.key.slot == 0
        || request.key.generation == 0
    {
        return Err(BackendError);
    }
    // Strict lock ordering across stores: ProvisionLedger first, then OwnershipJournal.
    let ledger = ProvisionLedger::open(state)?;
    ledger.retire_prior_boots()?;
    let mut journal = OwnershipJournal::open(state).map_err(|_| BackendError)?;

    let mut record = ledger.find(request.key)?.ok_or(BackendError)?;
    if record.route_association.is_none() {
        return Err(BackendError);
    }
    let spec = record.associated_route_spec().ok_or(BackendError)?;
    if spec.owner.peer.uid != request.allowed_uid {
        return Err(BackendError);
    }

    if record.boot_id != boot_id()? {
        if record.phase != ProvisionPhase::PriorBootRetired {
            return Err(BackendError);
        }
        if let Some(entry) = journal.payload().entries.get(&request.key.slot) {
            if entry.spec != spec {
                return Err(BackendError);
            }
            let mut payload = journal.payload().clone();
            payload.entries.remove(&request.key.slot);
            journal.commit(payload).map_err(|_| BackendError)?;
        }
        return Ok(CombinedRecoveryStatus::RetiredPriorBoot);
    }

    if record.phase == ProvisionPhase::Released {
        if journal.payload().entries.contains_key(&request.key.slot)
            || journal
                .payload()
                .generations
                .get(&request.key.slot)
                .is_some_and(|high| *high > request.key.generation)
        {
            return Err(BackendError);
        }
        AnchorLocation::require_absent(state, record)?;
        return match fs::symlink_metadata(scope_path(parent, request.key)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(CombinedRecoveryStatus::AlreadyReleased)
            }
            _ => Err(BackendError),
        };
    }

    if !matches!(
        record.phase,
        ProvisionPhase::RouteAssociated | ProvisionPhase::Releasing
    ) || journal
        .payload()
        .generations
        .get(&request.key.slot)
        .is_some_and(|high| *high > request.key.generation)
    {
        return Err(BackendError);
    }

    let pending_admission = match journal.payload().entries.get(&request.key.slot) {
        Some(entry) if entry.intent != JournalIntent::Admission => {
            if entry.spec == spec
                && let Ok(scope) = HostScope::capture_at(state, parent, spec, record, fixture)
            {
                let _ = scope.network.quarantine(&provision_marker(record));
                let _ = scope.network.quarantine(&spec.ownership_marker());
            }
            return Err(BackendError);
        }
        Some(entry) => {
            if entry.spec != spec {
                return Err(BackendError);
            }
            true
        }
        None => false,
    };

    let expected_scope = record.scope.ok_or(BackendError)?;
    let expected_net = record.network.ok_or(BackendError)?;
    let anchor_id = record.anchor.ok_or(BackendError)?;
    if anchor_id.mount.is_none() {
        return Err(BackendError);
    }

    let parent_fd = File::open(parent).map_err(|_| BackendError)?;
    check_scope(parent, &parent_fd, cgroup_identity(&parent_fd)?)?;
    let path = scope_path(parent, request.key);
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
    if let Some(scope_file) = scope.as_ref() {
        check_scope(&path, scope_file, expected_scope)?;
        if !scope_empty(&path)? {
            if let Ok(anchor) = AnchorLocation::new(state, record, fixture)
                && let Ok(net) = anchor.open(anchor_id, expected_net)
            {
                let _ = net.quarantine(&provision_marker(record));
                let _ = net.quarantine(&spec.ownership_marker());
            }
            return Err(BackendError);
        }
    }

    let anchor = AnchorLocation::new(state, record, fixture)?;
    if record.phase == ProvisionPhase::RouteAssociated {
        let attested = HostScope::capture_at(state, parent, spec, record, fixture)?;
        attested.network.quarantine(&provision_marker(record))?;
    }

    if record.phase != ProvisionPhase::Releasing {
        let next = ProvisionRecord {
            phase: ProvisionPhase::Releasing,
            ..record
        };
        ledger.advance(record, next)?;
        record = next;
    }
    anchor.remove(anchor_id, expected_net, &provision_marker(record))?;
    if let Some(scope_file) = scope.as_ref() {
        check_scope(&path, scope_file, expected_scope)?;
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
    )?;

    if pending_admission {
        let mut payload = journal.payload().clone();
        payload.entries.remove(&request.key.slot);
        journal.commit(payload).map_err(|_| BackendError)?;
    }

    Ok(CombinedRecoveryStatus::ReleasedEmptyAssociatedScope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::RouteKey;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn recover_associated_scope_refuses_unprivileged_caller_without_writes() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let result = recover_associated_scope(
            dir.path(),
            CombinedRecoveryRequest {
                key: RouteKey {
                    slot: 1,
                    generation: 1,
                },
                allowed_uid: 1000,
            },
        );
        assert_eq!(result, Err(BackendError));
        assert!(!dir.path().join("provisioning").exists());
        assert!(!dir.path().join("ownership.json").exists());
    }

    #[test]
    fn recover_associated_scope_fixture_refuses_non_fixture_context_without_writes() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let result = recover_associated_scope_fixture(
            dir.path(),
            CombinedRecoveryRequest {
                key: RouteKey {
                    slot: 1,
                    generation: 1,
                },
                allowed_uid: 1000,
            },
        );
        assert_eq!(result, Err(BackendError));
        assert!(!dir.path().join("provisioning").exists());
        assert!(!dir.path().join("ownership.json").exists());
    }

    #[cfg(test)]
    fn spawn_fixture_member_and_associate(
        lease: &mut ProvisionedNamespace,
        parent_uid: u32,
        revisions: crate::models::RevisionFence,
    ) -> (std::process::Child, crate::models::RouteSpec) {
        use crate::{
            adapters::host_attestation::{identity, ns_identity},
            models::{Owner, RouteOwner, RouteSpec},
        };
        use std::{
            process::{Command, Stdio},
            thread,
            time::{Duration, Instant},
        };

        let target = lease.fixture_namespace_target().unwrap();
        let member = Command::new("/usr/bin/nsenter")
            .args([
                target.as_str(),
                "--",
                "/usr/bin/setpriv",
                "--pdeathsig",
                "KILL",
                "--bounding-set=-all",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--no-new-privs",
                "/usr/bin/sleep",
                "60",
            ])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = member.id();
        let scope_path = lease.scope_path_ref().to_path_buf();
        fs::write(scope_path.join("cgroup.procs"), pid.to_string()).unwrap();

        let expected_net = lease.record().network.unwrap();
        let expected_cg = format!(
            "0::/{}",
            scope_path.strip_prefix("/sys/fs/cgroup").unwrap().display()
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if Instant::now() >= deadline {
                panic!("fixture member did not settle inside provisioned scope");
            }
            if fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .map(|v| v.trim() == expected_cg)
                .unwrap_or(false)
                && identity(&File::open(format!("/proc/{pid}/ns/net")).unwrap())
                    .map(|id| id == expected_net)
                    .unwrap_or(false)
                && fs::read_link(format!("/proc/{pid}/exe")).ok().as_deref()
                    == Some(Path::new("/usr/bin/sleep"))
            {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let start_ticks: u64 = stat
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(19)
            .unwrap()
            .parse()
            .unwrap();
        let (user_device, user_inode) =
            ns_identity(Path::new(&format!("/proc/{pid}/ns/user"))).unwrap();
        let scope_id = lease.record().scope.unwrap();
        let spec = RouteSpec {
            key: lease.record().key,
            owner: RouteOwner {
                peer: Owner {
                    uid: parent_uid,
                    pid,
                },
                start_ticks,
                scope_device: scope_id.0,
                scope_inode: scope_id.1,
                net_device: expected_net.0,
                net_inode: expected_net.1,
                user_device,
                user_inode,
                boot_id: lease.record().boot_id,
            },
            revisions,
        };
        // Negative association checks before the valid association.
        assert!(lease.associate_route(spec, parent_uid + 1).is_err());
        let mut wrong_scope = spec;
        wrong_scope.owner.scope_inode += 1;
        assert!(lease.associate_route(wrong_scope, parent_uid).is_err());
        let mut wrong_net = spec;
        wrong_net.owner.net_inode += 1;
        assert!(lease.associate_route(wrong_net, parent_uid).is_err());
        let mut wrong_pid = spec;
        wrong_pid.owner.peer.pid = std::process::id();
        wrong_pid.owner.start_ticks = fs::read_to_string("/proc/self/stat")
            .unwrap()
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(19)
            .unwrap()
            .parse()
            .unwrap();
        assert!(lease.associate_route(wrong_pid, parent_uid).is_err());

        lease.associate_route(spec, parent_uid).unwrap();
        assert!(lease.associate_route(spec, parent_uid).is_err());
        (member, spec)
    }

    #[test]
    #[ignore = "requires isolated mapped user/network/mount namespace and delegated cgroup v2 scope"]
    fn actual_combined_route_association_sigkill_and_recovery() {
        use crate::{
            actions::{
                LifecycleError, RouteLifecycle,
                ownership_journal::{JournalEntry, JournalPayload},
            },
            adapters::host_recovery::HostRecoveryBackend,
            models::{
                AnchorIdentity, Owner, ProvisionRecord, RevisionFence, RouteAssociation,
                RouteOwner, RoutePhase, RouteSpec,
            },
        };
        use std::{
            collections::BTreeMap,
            process::{Child, Command, Stdio},
            thread,
            time::{Duration, Instant},
        };

        struct Guard(Child);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        crate::actions::native_fixture_launcher::check_fixture_context().unwrap();
        let parent_uid = mapped_parent_uid().unwrap();
        let parent = ProvisionedNamespace::fixture_parent().unwrap();

        if let Some(state_dir) = std::env::var_os("ROXI_QA_COMBINED_CRASH_STATE") {
            let scenario = std::env::var("ROXI_QA_COMBINED_SCENARIO").unwrap();
            let state = Path::new(&state_dir);
            let slot: u64 = std::env::var("ROXI_QA_COMBINED_SLOT")
                .unwrap()
                .parse()
                .unwrap();
            let key = RouteKey {
                slot,
                generation: 1,
            };
            let mut lease = ProvisionedNamespace::provision_anchored_fixture(state, key).unwrap();
            let revisions = RevisionFence {
                application: 101,
                group: Some(202),
                profile: 303,
            };
            let (_member, spec) =
                spawn_fixture_member_and_associate(&mut lease, parent_uid, revisions);
            let mut journal = OwnershipJournal::open(state).unwrap();
            let mut payload = JournalPayload::default();
            payload.generations.insert(key.slot, key.generation);
            let (phase, intent) = match scenario.as_str() {
                "A" => (RoutePhase::Active, JournalIntent::None),
                "C" => (RoutePhase::Pending, JournalIntent::Admission),
                other => panic!("unexpected scenario {other}"),
            };
            payload.entries.insert(
                key.slot,
                JournalEntry {
                    spec,
                    phase,
                    intent,
                },
            );
            journal.commit(payload).unwrap();
            drop(journal);
            fs::write(state.join("qa-ready"), serde_json::to_vec(&spec).unwrap()).unwrap();
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }

        let wait_empty = |scope_dir: &Path| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !scope_empty(scope_dir).unwrap() {
                assert!(Instant::now() < deadline, "scope did not become empty");
                thread::sleep(Duration::from_millis(10));
            }
        };

        let table_names = |net: &crate::adapters::host_attestation::PinnedNetwork| -> Vec<String> {
            let tables = net.nft_json(&["list", "tables"]).unwrap();
            tables["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|entry| entry.get("table"))
                .filter_map(|table| table["name"].as_str().map(str::to_owned))
                .collect()
        };

        // Scenario A: Active route + controller SIGKILL -> attested combined quarantine & fail-closed refusal.
        {
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 51,
                generation: 1,
            };
            let mut controller = Guard(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "actions::combined_recovery::tests::actual_combined_route_association_sigkill_and_recovery",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env("ROXI_QA_COMBINED_CRASH_STATE", state.path())
                    .env("ROXI_QA_COMBINED_SCENARIO", "A")
                    .env("ROXI_QA_COMBINED_SLOT", "51")
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .unwrap(),
            );
            let deadline = Instant::now() + Duration::from_secs(10);
            while !state.path().join("qa-ready").exists() {
                assert!(
                    Instant::now() < deadline && controller.0.try_wait().unwrap().is_none(),
                    "Scenario A controller exited early"
                );
                thread::sleep(Duration::from_millis(10));
            }
            let spec: RouteSpec =
                serde_json::from_slice(&fs::read(state.path().join("qa-ready")).unwrap()).unwrap();
            controller.0.kill().unwrap();
            controller.0.wait().unwrap();

            let scope_dir = scope_path(&parent, key);
            wait_empty(&scope_dir);

            let backend =
                HostRecoveryBackend::for_fixture(state.path(), &parent, parent_uid).unwrap();
            let journal = OwnershipJournal::open(state.path()).unwrap();
            assert!(matches!(
                RouteLifecycle::open(backend, journal),
                Err(LifecycleError::RecoveryRequired)
            ));

            let journal = OwnershipJournal::open(state.path()).unwrap();
            let entry = journal.payload().entries.get(&51).unwrap();
            assert_eq!(entry.phase, RoutePhase::RecoveryRequired);
            assert_eq!(entry.intent, JournalIntent::Recover);
            assert_eq!(entry.spec, spec);
            drop(journal);

            let ledger = ProvisionLedger::open(state.path()).unwrap();
            let rec = ledger.find(key).unwrap().unwrap();
            assert_eq!(rec.phase, ProvisionPhase::RouteAssociated);
            let anchor = AnchorLocation::new(state.path(), rec, true).unwrap();
            let net = anchor
                .open(rec.anchor.unwrap(), rec.network.unwrap())
                .unwrap();
            let names = table_names(&net);
            let prov_table = format!("rp_recover_{}", &provision_marker(rec)[4..]);
            let route_table = format!("rp_recover_{}", &spec.ownership_marker()[4..]);
            assert!(names.contains(&prov_table));
            assert!(names.contains(&route_table));

            // Prove dual-stack loopback traffic is dropped inside the quarantined anchored namespace.
            assert!(
                net.command("/usr/bin/ip", &["link", "set", "lo", "up"], None)
                    .unwrap()
                    .status
                    .success()
            );
            for addr in ["127.0.0.1", "::1"] {
                assert!(
                    !net.command("/usr/bin/ping", &["-c1", "-W1", addr], None)
                        .unwrap()
                        .status
                        .success()
                );
            }
            drop(net);
            drop(ledger);

            // Unassociated recovery must refuse RouteAssociated records.
            assert!(ProvisionedNamespace::recover_bridge_fixture(state.path(), key).is_err());
            // Combined recovery must refuse release while OwnershipJournal holds RecoveryRequired.
            assert!(
                recover_associated_scope_fixture(
                    state.path(),
                    CombinedRecoveryRequest {
                        key,
                        allowed_uid: parent_uid,
                    },
                )
                .is_err()
            );
            assert!(scope_dir.exists());
            let ledger = ProvisionLedger::open(state.path()).unwrap();
            let rec = ledger.find(key).unwrap().unwrap();
            AnchorLocation::new(state.path(), rec, true)
                .unwrap()
                .open(rec.anchor.unwrap(), rec.network.unwrap())
                .unwrap();
        }

        // Scenario B: Forged/mismatched OwnershipJournal entry -> zero kernel mutation.
        {
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 52,
                generation: 1,
            };
            let mut lease =
                ProvisionedNamespace::provision_anchored_fixture(state.path(), key).unwrap();
            let (mut member, spec) = spawn_fixture_member_and_associate(
                &mut lease,
                parent_uid,
                RevisionFence {
                    application: 11,
                    group: None,
                    profile: 22,
                },
            );
            let _ = member.kill();
            let _ = member.wait();
            // Drop lease without release() so keeper dies and durable RouteAssociated state remains.
            drop(lease);
            let scope_dir = scope_path(&parent, key);
            wait_empty(&scope_dir);

            let mut forged = spec;
            forged.revisions.profile += 1;
            let forged_table = format!("rp_recover_{}", &forged.ownership_marker()[4..]);

            let mut journal = OwnershipJournal::open(state.path()).unwrap();
            let mut payload = JournalPayload::default();
            payload.generations.insert(key.slot, key.generation);
            payload.entries.insert(
                key.slot,
                JournalEntry {
                    spec: forged,
                    phase: RoutePhase::Active,
                    intent: JournalIntent::None,
                },
            );
            journal.commit(payload).unwrap();
            drop(journal);

            let backend =
                HostRecoveryBackend::for_fixture(state.path(), &parent, parent_uid).unwrap();
            let journal = OwnershipJournal::open(state.path()).unwrap();
            assert!(matches!(
                RouteLifecycle::open(backend, journal),
                Err(LifecycleError::RecoveryRequired)
            ));

            let ledger = ProvisionLedger::open(state.path()).unwrap();
            let rec = ledger.find(key).unwrap().unwrap();
            let anchor = AnchorLocation::new(state.path(), rec, true).unwrap();
            let net = anchor
                .open(rec.anchor.unwrap(), rec.network.unwrap())
                .unwrap();
            let names = table_names(&net);
            assert!(names.contains(&format!("rp_recover_{}", &provision_marker(rec)[4..])));
            assert!(!names.contains(&forged_table));
        }

        // Scenario C: Crash after RouteAssociated with Pending/Admission + live foreign member refusal + combined release.
        {
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 53,
                generation: 1,
            };
            let mut controller = Guard(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "actions::combined_recovery::tests::actual_combined_route_association_sigkill_and_recovery",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env("ROXI_QA_COMBINED_CRASH_STATE", state.path())
                    .env("ROXI_QA_COMBINED_SCENARIO", "C")
                    .env("ROXI_QA_COMBINED_SLOT", "53")
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .unwrap(),
            );
            let deadline = Instant::now() + Duration::from_secs(10);
            while !state.path().join("qa-ready").exists() {
                assert!(
                    Instant::now() < deadline && controller.0.try_wait().unwrap().is_none(),
                    "Scenario C controller exited early"
                );
                thread::sleep(Duration::from_millis(10));
            }
            controller.0.kill().unwrap();
            controller.0.wait().unwrap();

            let scope_dir = scope_path(&parent, key);
            wait_empty(&scope_dir);

            // Unresolved RouteAssociated still blocks RouteLifecycle::open even when journal only has Admission.
            let backend =
                HostRecoveryBackend::for_fixture(state.path(), &parent, parent_uid).unwrap();
            let journal = OwnershipJournal::open(state.path()).unwrap();
            assert!(matches!(
                RouteLifecycle::open(backend, journal),
                Err(LifecycleError::RecoveryRequired)
            ));

            // A live unrelated member inside the scope must refuse release and survive untouched.
            let mut unrelated = Guard(Command::new("/usr/bin/sleep").arg("30").spawn().unwrap());
            fs::write(scope_dir.join("cgroup.procs"), unrelated.0.id().to_string()).unwrap();
            assert!(
                recover_associated_scope_fixture(
                    state.path(),
                    CombinedRecoveryRequest {
                        key,
                        allowed_uid: parent_uid,
                    },
                )
                .is_err()
            );
            assert!(unrelated.0.try_wait().unwrap().is_none());
            assert!(scope_dir.exists());

            unrelated.0.kill().unwrap();
            unrelated.0.wait().unwrap();
            wait_empty(&scope_dir);

            let status = recover_associated_scope_fixture(
                state.path(),
                CombinedRecoveryRequest {
                    key,
                    allowed_uid: parent_uid,
                },
            )
            .unwrap();
            assert_eq!(status, CombinedRecoveryStatus::ReleasedEmptyAssociatedScope);
            assert!(!scope_dir.exists());

            let ledger = ProvisionLedger::open(state.path()).unwrap();
            let rec = ledger.find(key).unwrap().unwrap();
            assert_eq!(rec.phase, ProvisionPhase::Released);
            ledger.require_clear().unwrap();
            AnchorLocation::require_absent(state.path(), rec).unwrap();
            drop(ledger);

            let journal = OwnershipJournal::open(state.path()).unwrap();
            assert!(journal.payload().entries.is_empty());
            assert_eq!(journal.payload().generations.get(&53), Some(&1));
            drop(journal);

            let backend =
                HostRecoveryBackend::for_fixture(state.path(), &parent, parent_uid).unwrap();
            let manager =
                RouteLifecycle::open(backend, OwnershipJournal::open(state.path()).unwrap())
                    .unwrap();
            assert_eq!(manager.next_generation(53), Some(2));
            drop(manager);

            assert_eq!(
                recover_associated_scope_fixture(
                    state.path(),
                    CombinedRecoveryRequest {
                        key,
                        allowed_uid: parent_uid,
                    },
                )
                .unwrap(),
                CombinedRecoveryStatus::AlreadyReleased
            );
            let ledger = ProvisionLedger::open(state.path()).unwrap();
            assert!(ledger.reserve(key).is_err());
        }

        // Scenario D: Prior-boot RouteAssociated + prior-boot OwnershipJournal retirement.
        {
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 54,
                generation: 3,
            };
            let mut old_boot = boot_id().unwrap();
            old_boot[0] ^= 0x80;
            let spec = RouteSpec {
                key,
                owner: RouteOwner {
                    peer: Owner {
                        uid: parent_uid,
                        pid: 4242,
                    },
                    start_ticks: 77,
                    scope_device: 11,
                    scope_inode: 12,
                    net_device: 13,
                    net_inode: 14,
                    user_device: 15,
                    user_inode: 16,
                    boot_id: old_boot,
                },
                revisions: RevisionFence {
                    application: 5,
                    group: Some(6),
                    profile: 7,
                },
            };
            let record = ProvisionRecord {
                version: 1,
                key,
                boot_id: old_boot,
                phase: ProvisionPhase::RouteAssociated,
                scope: Some((11, 12)),
                network: Some((13, 14)),
                anchor: Some(AnchorIdentity {
                    directory: (20, 21),
                    placeholder: (20, 22),
                    mount_namespace: (20, 23),
                    parent_mount: 24,
                    mount: Some(25),
                }),
                route_association: Some(RouteAssociation {
                    owner: spec.owner,
                    revisions: spec.revisions,
                }),
            };
            let ledger = ProvisionLedger::open(state.path()).unwrap();
            ledger.seed_record_for_tests(record).unwrap();
            drop(ledger);

            let mut journal = OwnershipJournal::open(state.path()).unwrap();
            journal
                .commit(JournalPayload {
                    sequence: 0,
                    generations: BTreeMap::from([(54, 3)]),
                    entries: BTreeMap::from([(
                        54,
                        JournalEntry {
                            spec,
                            phase: RoutePhase::Active,
                            intent: JournalIntent::None,
                        },
                    )]),
                })
                .unwrap();
            drop(journal);

            let backend =
                HostRecoveryBackend::for_fixture(state.path(), &parent, parent_uid).unwrap();
            let manager =
                RouteLifecycle::open(backend, OwnershipJournal::open(state.path()).unwrap())
                    .unwrap();
            assert_eq!(manager.next_generation(54), Some(4));
            drop(manager);

            let ledger = ProvisionLedger::open(state.path()).unwrap();
            ledger.require_clear().unwrap();
            assert_eq!(
                ledger.find(key).unwrap().unwrap().phase,
                ProvisionPhase::PriorBootRetired
            );
            assert!(ledger.reserve(key).is_err());
            drop(ledger);

            let journal = OwnershipJournal::open(state.path()).unwrap();
            assert!(journal.payload().entries.is_empty());
            assert_eq!(journal.payload().generations.get(&54), Some(&3));
        }

        println!(
            "combined RouteAssociated + OwnershipJournal SIGKILL/recovery, forged-entry guard isolation, live-member refusal, empty release and prior-boot retirement verified"
        );
    }
}
