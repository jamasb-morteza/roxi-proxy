//! Production recovery evidence. Root-provisioned scope and namespace anchors
//! are required; neither a caller PID nor a matching numeric route ID is a grant.
use super::{namespace_anchor::AnchorLocation, provision_ledger::private_directory};
use crate::{
    contracts::BackendError,
    models::{AnchorIdentity, ProvisionPhase, ProvisionRecord, RouteSpec},
};
use std::{
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(crate) const CGROUP2_MAGIC: u64 = 0x63677270;
const NSFS_MAGIC: u64 = 0x6e736673;
const PROC_USER_INIT_INO: u64 = 0xEFFF_FFFD;

pub(crate) fn boot_id() -> Result<[u8; 16], BackendError> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| BackendError)?;
    let compact = raw.trim().replace('-', "");
    let mut id = [0; 16];
    hex::decode_to_slice(compact, &mut id).map_err(|_| BackendError)?;
    if id == [0; 16] {
        return Err(BackendError);
    }
    Ok(id)
}

pub(crate) fn identity(file: &File) -> Result<(u64, u64), BackendError> {
    let meta = file.metadata().map_err(|_| BackendError)?;
    Ok((meta.dev(), meta.ino()))
}

pub(crate) fn ns_identity(path: &Path) -> Result<(u64, u64), BackendError> {
    identity(&File::open(path).map_err(|_| BackendError)?)
}

pub(crate) fn mapped_parent_uid() -> Result<u32, BackendError> {
    let map = fs::read_to_string("/proc/self/uid_map").map_err(|_| BackendError)?;
    let fields: Vec<_> = map.split_whitespace().collect();
    if fields.len() != 3 || fields[0] != "0" || fields[2] != "1" {
        return Err(BackendError);
    }
    let uid: u32 = fields[1].parse().map_err(|_| BackendError)?;
    if uid == 0 || uid == u32::MAX {
        return Err(BackendError);
    }
    Ok(uid)
}

pub(crate) fn trusted_directory(path: &Path) -> Result<(), BackendError> {
    if !path.is_absolute() || fs::canonicalize(path).map_err(|_| BackendError)? != path {
        return Err(BackendError);
    }
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| BackendError)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(BackendError);
        }
    }
    Ok(())
}

fn host_status_identity_valid(euid: u32, uid_map: &str, gid_map: &str, self_user_ino: u64) -> bool {
    euid == 0
        && uid_map.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"]
        && gid_map.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"]
        && self_user_ino == PROC_USER_INIT_INO
}

fn check_optional_init_ns(self_path: &Path, init_path: &Path) -> Result<(), BackendError> {
    let self_id = ns_identity(self_path)?;
    match File::open(init_path) {
        Ok(file) => {
            if identity(&file)? != self_id {
                return Err(BackendError);
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        Err(_) => Err(BackendError),
    }
}

/// Host identity check for the capability-free status service (`User=root`,
/// `Group=<desktop-gid>`, empty capability bounding set). Linux
/// `ptrace_may_access` denies `/proc/1/ns/*` when `gid != 0` and
/// `CAP_SYS_PTRACE` is absent, so verify full identity maps and
/// `PROC_USER_INIT_INO`, then cross-check PID 1 when readable.
pub(crate) fn require_host_status_controller() -> Result<(), BackendError> {
    let euid = rustix::process::geteuid().as_raw();
    let uid_map = fs::read_to_string("/proc/self/uid_map").map_err(|_| BackendError)?;
    let gid_map = fs::read_to_string("/proc/self/gid_map").map_err(|_| BackendError)?;
    let (_, self_user_ino) = ns_identity(Path::new("/proc/self/ns/user"))?;
    if !host_status_identity_valid(euid, &uid_map, &gid_map, self_user_ino) {
        return Err(BackendError);
    }
    check_optional_init_ns(
        Path::new("/proc/self/ns/user"),
        Path::new("/proc/1/ns/user"),
    )?;
    check_optional_init_ns(Path::new("/proc/self/ns/net"), Path::new("/proc/1/ns/net"))?;
    Ok(())
}

pub(crate) fn require_host_controller() -> Result<(), BackendError> {
    if !rustix::process::geteuid().is_root()
        || fs::read_to_string("/proc/self/uid_map")
            .map_err(|_| BackendError)?
            .split_whitespace()
            .collect::<Vec<_>>()
            != ["0", "0", "4294967295"]
        || ns_identity(Path::new("/proc/self/ns/user"))?
            != ns_identity(Path::new("/proc/1/ns/user"))?
        || ns_identity(Path::new("/proc/self/ns/net"))? != ns_identity(Path::new("/proc/1/ns/net"))?
    {
        return Err(BackendError);
    }
    Ok(())
}

pub(crate) struct PinnedNetwork {
    pub(crate) file: File,
    expected: (u64, u64),
}

impl PinnedNetwork {
    pub(crate) fn capture(
        file: File,
        expected: (u64, u64),
        forbidden: &[(u64, u64)],
    ) -> Result<Self, BackendError> {
        if rustix::fs::fstatfs(&file).map_err(|_| BackendError)?.f_type as u64 != NSFS_MAGIC
            || identity(&file)? != expected
            || forbidden.contains(&expected)
        {
            return Err(BackendError);
        }
        Ok(Self { file, expected })
    }

    pub(crate) fn verify(&self) -> Result<(), BackendError> {
        if identity(&self.file)? != self.expected {
            return Err(BackendError);
        }
        Ok(())
    }
}

fn verify_scope_path(path: &Path, fixture: bool) -> Result<(), BackendError> {
    if !fixture {
        return trusted_directory(path);
    }
    if !path.is_absolute() || fs::canonicalize(path).map_err(|_| BackendError)? != path {
        return Err(BackendError);
    }
    let meta = fs::symlink_metadata(path).map_err(|_| BackendError)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(BackendError);
    }
    Ok(())
}

pub(crate) struct HostScope {
    spec: RouteSpec,
    path: PathBuf,
    directory: File,
    anchor: AnchorLocation,
    anchor_id: AnchorIdentity,
    fixture: bool,
    pub(crate) network: PinnedNetwork,
}

impl HostScope {
    pub(crate) fn capture_at(
        state: &Path,
        cgroup_parent: &Path,
        spec: RouteSpec,
        record: ProvisionRecord,
        fixture: bool,
    ) -> Result<Self, BackendError> {
        if fixture {
            crate::actions::native_fixture_launcher::check_fixture_context()?;
            private_directory(state)?;
            if cgroup_parent
                != super::provisioned_namespace::ProvisionedNamespace::fixture_parent()?
                || spec.owner.peer.uid != mapped_parent_uid()?
            {
                return Err(BackendError);
            }
        } else {
            require_host_controller()?;
            trusted_directory(state)?;
            let expected_parent = Path::new("/sys/fs/cgroup/roxiproxy.slice");
            if cgroup_parent != expected_parent {
                return Err(BackendError);
            }
            trusted_directory(cgroup_parent)?;
        }
        if boot_id()? != spec.owner.boot_id
            || record.boot_id != spec.owner.boot_id
            || record.key != spec.key
            || spec.owner.peer.uid == 0
            || spec.owner.peer.uid == u32::MAX
            || spec.key.slot == 0
            || spec.key.generation == 0
            || !matches!(
                record.phase,
                ProvisionPhase::RouteAssociated | ProvisionPhase::Releasing
            )
            || record.associated_route_spec() != Some(spec)
            || record.scope != Some((spec.owner.scope_device, spec.owner.scope_inode))
            || record.network != Some((spec.owner.net_device, spec.owner.net_inode))
        {
            return Err(BackendError);
        }
        let anchor_id = record.anchor.ok_or(BackendError)?;
        if anchor_id.mount.is_none() {
            return Err(BackendError);
        }
        let path = cgroup_parent.join(format!(
            "roxiproxy-{}-{}.scope",
            spec.key.slot, spec.key.generation
        ));
        verify_scope_path(&path, fixture)?;
        let directory = File::open(&path).map_err(|_| BackendError)?;
        if rustix::fs::fstatfs(&directory)
            .map_err(|_| BackendError)?
            .f_type as u64
            != CGROUP2_MAGIC
            || identity(&directory)? != (spec.owner.scope_device, spec.owner.scope_inode)
        {
            return Err(BackendError);
        }
        let anchor = AnchorLocation::new(state, record, fixture)?;
        let network = anchor.open(anchor_id, (spec.owner.net_device, spec.owner.net_inode))?;
        let result = Self {
            spec,
            path,
            directory,
            anchor,
            anchor_id,
            fixture,
            network,
        };
        result.verify()?;
        Ok(result)
    }

    pub(crate) fn verify(&self) -> Result<(), BackendError> {
        if self.fixture {
            crate::actions::native_fixture_launcher::check_fixture_context()?;
        }
        verify_scope_path(&self.path, self.fixture)?;
        self.network.verify()?;
        let scope = (self.spec.owner.scope_device, self.spec.owner.scope_inode);
        if boot_id()? != self.spec.owner.boot_id
            || identity(&self.directory)? != scope
            || ns_identity(&self.path)? != scope
        {
            return Err(BackendError);
        }
        self.anchor.open(
            self.anchor_id,
            (self.spec.owner.net_device, self.spec.owner.net_inode),
        )?;
        // A live original PID must still match its independently observed
        // process generation, credentials, membership and both namespaces.
        // An exited/reused PID is never used as a namespace entry target.
        verify_original_process(&self.spec, &self.path, self.fixture)?;
        Ok(())
    }
}

fn process_start(raw: &str) -> Result<(u64, bool), BackendError> {
    let (_, tail) = raw.rsplit_once(')').ok_or(BackendError)?;
    let mut fields = tail.split_whitespace();
    let state = fields.next().ok_or(BackendError)?;
    let ticks = fields
        .nth(18)
        .ok_or(BackendError)?
        .parse()
        .map_err(|_| BackendError)?;
    Ok((ticks, state == "Z" || state == "X"))
}

pub(crate) fn verify_original_process(
    spec: &RouteSpec,
    scope: &Path,
    fixture: bool,
) -> Result<(), BackendError> {
    if fixture {
        crate::actions::native_fixture_launcher::check_fixture_context()?;
        if spec.owner.peer.uid != mapped_parent_uid()? {
            return Err(BackendError);
        }
    }
    let proc = PathBuf::from(format!("/proc/{}", spec.owner.peer.pid));
    let stat = proc.join("stat");
    let raw = match fs::read_to_string(&stat) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(BackendError),
    };
    let (ticks, dead) = process_start(&raw)?;
    if ticks != spec.owner.start_ticks || dead {
        // This is not the recorded live process. Only the durable root-owned
        // anchors (already checked) can authorize containment, never this PID.
        return Ok(());
    }
    let status = fs::read_to_string(proc.join("status")).map_err(|_| BackendError)?;
    let expected_uid = if fixture {
        "0".to_owned()
    } else {
        spec.owner.peer.uid.to_string()
    };
    let uids: Vec<_> = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .ok_or(BackendError)?
        .split_whitespace()
        .collect();
    let membership = fs::read_to_string(proc.join("cgroup")).map_err(|_| BackendError)?;
    let expected = scope
        .strip_prefix("/sys/fs/cgroup")
        .map_err(|_| BackendError)?;
    if uids != [expected_uid.as_str(); 4]
        || membership.trim() != format!("0::/{}", expected.display())
        || ns_identity(&proc.join("ns/net"))? != (spec.owner.net_device, spec.owner.net_inode)
        || ns_identity(&proc.join("ns/user"))? != (spec.owner.user_device, spec.owner.user_inode)
        || process_start(&fs::read_to_string(&stat).map_err(|_| BackendError)?)? != (ticks, false)
    {
        return Err(BackendError);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_host_namespace_and_non_namespace_descriptors() {
        let file = File::open("/proc/self/ns/net").unwrap();
        let id = identity(&file).unwrap();
        assert!(PinnedNetwork::capture(file, id, &[id]).is_err());
        let ordinary = File::open("/proc/self/stat").unwrap();
        let id = identity(&ordinary).unwrap();
        assert!(PinnedNetwork::capture(ordinary, id, &[]).is_err());
    }

    #[test]
    fn reads_current_kernel_boot_and_process_generation() {
        assert_ne!(boot_id().unwrap(), [0; 16]);
        let raw = fs::read_to_string("/proc/self/stat").unwrap();
        assert!(process_start(&raw).unwrap().0 > 0);
        assert!(process_start("bad").is_err());
    }
    #[test]
    fn independently_checks_live_process_credentials_membership_and_namespaces() {
        use crate::models::{Owner, RevisionFence, RouteKey, RouteOwner};
        let raw = fs::read_to_string("/proc/self/cgroup").unwrap();
        let path = PathBuf::from("/sys/fs/cgroup").join(raw.trim().strip_prefix("0::/").unwrap());
        let pid = std::process::id();
        let (start_ticks, _) =
            process_start(&fs::read_to_string("/proc/self/stat").unwrap()).unwrap();
        let (net_device, net_inode) = ns_identity(Path::new("/proc/self/ns/net")).unwrap();
        let (user_device, user_inode) = ns_identity(Path::new("/proc/self/ns/user")).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let mut spec = RouteSpec {
            key: RouteKey {
                slot: 1,
                generation: 1,
            },
            owner: RouteOwner {
                peer: Owner { uid, pid },
                start_ticks,
                scope_device: 1,
                scope_inode: 2,
                net_device,
                net_inode,
                user_device,
                user_inode,
                boot_id: boot_id().unwrap(),
            },
            revisions: RevisionFence {
                application: 1,
                group: None,
                profile: 1,
            },
        };
        assert!(verify_original_process(&spec, &path, false).is_ok());
        spec.owner.peer.uid ^= 1;
        assert!(verify_original_process(&spec, &path, false).is_err());
        spec.owner.peer.uid = uid;
        assert!(verify_original_process(&spec, &path.join("wrong"), false).is_err());
        spec.owner.net_inode ^= 1;
        assert!(verify_original_process(&spec, &path, false).is_err());
        spec.owner.net_inode = net_inode;
        spec.owner.user_inode ^= 1;
        assert!(verify_original_process(&spec, &path, false).is_err());
    }

    #[test]
    fn host_status_controller_rejects_non_root_mapped_userns_and_wrong_inode() {
        let full = "0 0 4294967295\n";
        assert!(host_status_identity_valid(
            0,
            full,
            full,
            PROC_USER_INIT_INO
        ));
        assert!(!host_status_identity_valid(
            1000,
            full,
            full,
            PROC_USER_INIT_INO
        ));
        assert!(!host_status_identity_valid(
            0,
            "0 1000 1\n",
            full,
            PROC_USER_INIT_INO
        ));
        assert!(!host_status_identity_valid(
            0,
            full,
            "0 1000 1\n",
            PROC_USER_INIT_INO
        ));
        assert!(!host_status_identity_valid(
            0,
            full,
            full,
            PROC_USER_INIT_INO + 1
        ));
        if !rustix::process::geteuid().is_root() {
            assert!(require_host_status_controller().is_err());
        }
    }
}
