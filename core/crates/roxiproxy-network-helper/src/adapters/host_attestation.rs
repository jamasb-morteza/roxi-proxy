//! Production recovery evidence. Root-provisioned scope and namespace anchors
//! are required; neither a caller PID nor a matching numeric route ID is a grant.
use crate::{contracts::BackendError, models::RouteSpec};
use std::{
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(super) const CGROUP2_MAGIC: u64 = 0x63677270;
const NSFS_MAGIC: u64 = 0x6e736673;

pub(super) fn boot_id() -> Result<[u8; 16], BackendError> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| BackendError)?;
    let compact = raw.trim().replace('-', "");
    let mut id = [0; 16];
    hex::decode_to_slice(compact, &mut id).map_err(|_| BackendError)?;
    if id == [0; 16] {
        return Err(BackendError);
    }
    Ok(id)
}

pub(super) fn identity(file: &File) -> Result<(u64, u64), BackendError> {
    let meta = file.metadata().map_err(|_| BackendError)?;
    Ok((meta.dev(), meta.ino()))
}

pub(super) fn ns_identity(path: &Path) -> Result<(u64, u64), BackendError> {
    identity(&File::open(path).map_err(|_| BackendError)?)
}

pub(super) fn trusted_directory(path: &Path) -> Result<(), BackendError> {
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

pub(super) fn require_host_controller() -> Result<(), BackendError> {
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

pub(super) struct PinnedNetwork {
    pub(super) file: File,
    expected: (u64, u64),
}

impl PinnedNetwork {
    pub(super) fn capture(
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

    pub(super) fn verify(&self) -> Result<(), BackendError> {
        if identity(&self.file)? != self.expected {
            return Err(BackendError);
        }
        Ok(())
    }
}

pub(super) struct HostScope {
    spec: RouteSpec,
    path: PathBuf,
    directory: File,
    anchor: PathBuf,
    pub(super) network: PinnedNetwork,
}

impl HostScope {
    pub(super) fn capture(state: &Path, spec: RouteSpec) -> Result<Self, BackendError> {
        require_host_controller()?;
        if boot_id()? != spec.owner.boot_id
            || spec.owner.peer.uid == 0
            || spec.key.slot == 0
            || spec.key.generation == 0
        {
            return Err(BackendError);
        }
        // The future privileged provisioner must create these exact root-only
        // anchors before route admission. Never search arbitrary user cgroups.
        let path = PathBuf::from("/sys/fs/cgroup/roxiproxy.slice").join(format!(
            "roxiproxy-{}-{}.scope",
            spec.key.slot, spec.key.generation
        ));
        trusted_directory(&path)?;
        let directory = File::open(&path).map_err(|_| BackendError)?;
        if rustix::fs::fstatfs(&directory)
            .map_err(|_| BackendError)?
            .f_type as u64
            != CGROUP2_MAGIC
            || identity(&directory)? != (spec.owner.scope_device, spec.owner.scope_inode)
        {
            return Err(BackendError);
        }
        let anchors = state.join("netns");
        trusted_directory(&anchors)?;
        let meta = fs::symlink_metadata(&anchors).map_err(|_| BackendError)?;
        if meta.mode() & 0o7777 != 0o700 {
            return Err(BackendError);
        }
        let anchor = anchors.join(spec.ownership_marker());
        if fs::canonicalize(&anchor).map_err(|_| BackendError)? != anchor {
            return Err(BackendError);
        }
        let anchor_meta = fs::symlink_metadata(&anchor).map_err(|_| BackendError)?;
        if !anchor_meta.is_file() || anchor_meta.uid() != 0 {
            return Err(BackendError);
        }
        let network = PinnedNetwork::capture(
            File::open(&anchor).map_err(|_| BackendError)?,
            (spec.owner.net_device, spec.owner.net_inode),
            &[
                ns_identity(Path::new("/proc/self/ns/net"))?,
                ns_identity(Path::new("/proc/1/ns/net"))?,
            ],
        )?;
        let result = Self {
            spec,
            path,
            directory,
            anchor,
            network,
        };
        result.verify()?;
        Ok(result)
    }

    pub(super) fn verify(&self) -> Result<(), BackendError> {
        trusted_directory(&self.path)?;
        trusted_directory(self.anchor.parent().ok_or(BackendError)?)?;
        self.network.verify()?;
        let scope = (self.spec.owner.scope_device, self.spec.owner.scope_inode);
        if boot_id()? != self.spec.owner.boot_id
            || identity(&self.directory)? != scope
            || ns_identity(&self.path)? != scope
            || fs::canonicalize(&self.anchor).map_err(|_| BackendError)? != self.anchor
            || ns_identity(&self.anchor)? != (self.spec.owner.net_device, self.spec.owner.net_inode)
        {
            return Err(BackendError);
        }
        // A live original PID must still match its independently observed
        // process generation, credentials, membership and both namespaces.
        // An exited/reused PID is never used as a namespace entry target.
        verify_original_process(&self.spec, &self.path)?;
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

fn verify_original_process(spec: &RouteSpec, scope: &Path) -> Result<(), BackendError> {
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
    let uid = spec.owner.peer.uid.to_string();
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
    if uids != [uid.as_str(); 4]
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
        assert!(verify_original_process(&spec, &path).is_ok());
        spec.owner.peer.uid ^= 1;
        assert!(verify_original_process(&spec, &path).is_err());
        spec.owner.peer.uid = uid;
        assert!(verify_original_process(&spec, &path.join("wrong")).is_err());
        spec.owner.net_inode ^= 1;
        assert!(verify_original_process(&spec, &path).is_err());
        spec.owner.net_inode = net_inode;
        spec.owner.user_inode ^= 1;
        assert!(verify_original_process(&spec, &path).is_err());
    }
}
