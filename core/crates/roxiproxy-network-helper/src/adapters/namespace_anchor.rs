//! Durable inert network namespace anchor. All mutations require a trusted
//! controller, a private state directory, a non-propagating mount, and an
//! exact boot-local unique mount identity. Never adopt a same-name object.
use super::{
    host_attestation::{
        PinnedNetwork, boot_id, identity, ns_identity, require_host_controller, trusted_directory,
    },
    provision_ledger::{private_directory, validate_key},
};
use crate::{
    contracts::BackendError,
    models::{AnchorIdentity, ProvisionRecord},
};
use rustix::{
    fs::{AtFlags, StatxFlags, statx},
    mount::{UnmountFlags, mount_bind, unmount},
};
use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

const NSFS_MAGIC: u64 = 0x6e736673;
// Linux 6.8 STATX_MNT_ID_UNIQUE. Unlike STATX_MNT_ID this is not recycled
// during a boot. Older kernels must refuse, not fall back to a weak ID.
const UNIQUE_MOUNT: u32 = 0x4000;
fn unique_mount(file: &File) -> Result<u64, BackendError> {
    let s = statx(
        file,
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::from_bits_retain(UNIQUE_MOUNT),
    )
    .map_err(|_| BackendError)?;
    if s.stx_mask & UNIQUE_MOUNT == 0 || s.stx_mnt_id == 0 {
        return Err(BackendError);
    }
    Ok(s.stx_mnt_id)
}
fn mount_ns() -> Result<(u64, u64), BackendError> {
    ns_identity(Path::new("/proc/self/ns/mnt"))
}
fn check_context(state: &Path, fixture: bool) -> Result<(), BackendError> {
    private_directory(state)?;
    if fixture {
        crate::actions::native_fixture_launcher::check_fixture_context()?;
        let parent = std::env::var("ROXI_QA_PARENT_MOUNT").map_err(|_| BackendError)?;
        if fs::read_link("/proc/self/ns/mnt")
            .map_err(|_| BackendError)?
            .to_string_lossy()
            == parent
        {
            return Err(BackendError);
        }
    } else {
        require_host_controller()?;
        trusted_directory(state)?;
        if mount_ns()? != ns_identity(Path::new("/proc/1/ns/mnt"))? {
            return Err(BackendError);
        }
    }
    Ok(())
}
fn no_propagation(file: &File) -> Result<(), BackendError> {
    let s = statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).map_err(|_| BackendError)?;
    if s.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(BackendError);
    }
    let raw = fs::read_to_string("/proc/self/mountinfo").map_err(|_| BackendError)?;
    let id = s.stx_mnt_id.to_string();
    let mut found = 0;
    for line in raw.lines() {
        let (pre, _) = line.split_once(" - ").ok_or(BackendError)?;
        let fields: Vec<_> = pre.split_whitespace().collect();
        if fields.first().copied() != Some(id.as_str()) {
            continue;
        }
        if fields.len() < 6
            || fields[6..].iter().any(|f| {
                f.starts_with("shared:")
                    || f.starts_with("master:")
                    || f.starts_with("propagate_from:")
                    || *f == "unbindable"
            })
        {
            return Err(BackendError);
        }
        found += 1;
    }
    if found != 1 {
        return Err(BackendError);
    }
    Ok(())
}
fn checked_file(path: &Path) -> Result<File, BackendError> {
    if fs::canonicalize(path).map_err(|_| BackendError)? != path {
        return Err(BackendError);
    }
    let file = File::open(path).map_err(|_| BackendError)?;
    let m = fs::symlink_metadata(path).map_err(|_| BackendError)?;
    if !m.is_file() || (m.dev(), m.ino()) != identity(&file)? {
        return Err(BackendError);
    }
    Ok(file)
}
fn placeholder(file: &File) -> Result<(), BackendError> {
    let m = file.metadata().map_err(|_| BackendError)?;
    if !m.is_file()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.nlink() != 1
        || m.len() != 0
        || m.mode() & 0o7777 != 0o600
        || rustix::fs::fstatfs(file).map_err(|_| BackendError)?.f_type as u64 == NSFS_MAGIC
    {
        return Err(BackendError);
    }
    Ok(())
}

pub(crate) struct AnchorLocation {
    state: PathBuf,
    directory: PathBuf,
    file: PathBuf,
    fixture: bool,
}
impl AnchorLocation {
    fn path(state: &Path, record: ProvisionRecord) -> PathBuf {
        state.join("provisioned-netns").join(format!(
            "{}-{}-{}.net",
            hex::encode(record.boot_id),
            record.key.slot,
            record.key.generation
        ))
    }
    pub(crate) fn require_absent(
        state: &Path,
        record: ProvisionRecord,
    ) -> Result<(), BackendError> {
        let directory = state.join("provisioned-netns");
        match fs::symlink_metadata(&directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(BackendError),
            Ok(_) => private_directory(&directory)?,
        }
        match fs::symlink_metadata(Self::path(state, record)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(BackendError),
        }
    }
    pub(crate) fn preflight(state: &Path, fixture: bool) -> Result<(), BackendError> {
        check_context(state, fixture)?;
        let directory = state.join("provisioned-netns");
        match fs::symlink_metadata(&directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let f = File::open(state).map_err(|_| BackendError)?;
                no_propagation(&f)?;
                unique_mount(&f)?;
            }
            Ok(_) => {
                private_directory(&directory)?;
                let f = File::open(directory).map_err(|_| BackendError)?;
                no_propagation(&f)?;
                unique_mount(&f)?;
            }
            Err(_) => return Err(BackendError),
        }
        Ok(())
    }

    pub(crate) fn new(
        state: &Path,
        record: ProvisionRecord,
        fixture: bool,
    ) -> Result<Self, BackendError> {
        check_context(state, fixture)?;
        validate_key(record.key)?;
        if record.boot_id != boot_id()? || record.network.is_none() {
            return Err(BackendError);
        }
        let directory = state.join("provisioned-netns");
        let file = Self::path(state, record);
        Ok(Self {
            state: state.into(),
            directory,
            file,
            fixture,
        })
    }
    fn directory_file(&self) -> Result<File, BackendError> {
        check_context(&self.state, self.fixture)?;
        private_directory(&self.directory)?;
        let file = File::open(&self.directory).map_err(|_| BackendError)?;
        no_propagation(&file)?;
        Ok(file)
    }
    fn verify_directory(&self, a: AnchorIdentity) -> Result<File, BackendError> {
        let f = self.directory_file()?;
        if mount_ns()? != a.mount_namespace
            || identity(&f)? != a.directory
            || unique_mount(&f)? != a.parent_mount
        {
            return Err(BackendError);
        }
        Ok(f)
    }
    pub(crate) fn prepare(&self) -> Result<AnchorIdentity, BackendError> {
        check_context(&self.state, self.fixture)?;
        match fs::create_dir(&self.directory) {
            Ok(()) => {
                fs::set_permissions(&self.directory, fs::Permissions::from_mode(0o700))
                    .map_err(|_| BackendError)?;
                File::open(&self.state)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| BackendError)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(BackendError),
        }
        let dir = self.directory_file()?;
        let parent_mount = unique_mount(&dir)?;
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.file)
            .map_err(|_| BackendError)?;
        placeholder(&f)?;
        if unique_mount(&f)? != parent_mount {
            return Err(BackendError);
        }
        f.sync_all().map_err(|_| BackendError)?;
        dir.sync_all().map_err(|_| BackendError)?;
        Ok(AnchorIdentity {
            directory: identity(&dir)?,
            placeholder: identity(&f)?,
            mount_namespace: mount_ns()?,
            parent_mount,
            mount: None,
        })
    }
    fn verify_placeholder(&self, a: AnchorIdentity) -> Result<File, BackendError> {
        self.verify_directory(a)?;
        let f = checked_file(&self.file)?;
        placeholder(&f)?;
        if identity(&f)? != a.placeholder || unique_mount(&f)? != a.parent_mount {
            return Err(BackendError);
        }
        Ok(f)
    }
    pub(crate) fn attach(
        &self,
        a: AnchorIdentity,
        network: &PinnedNetwork,
        expected: (u64, u64),
    ) -> Result<AnchorIdentity, BackendError> {
        if a.mount.is_some() {
            return Err(BackendError);
        }
        self.verify_placeholder(a)?;
        network.verify()?;
        if identity(&network.file)? != expected
            || expected == ns_identity(Path::new("/proc/self/ns/net"))?
        {
            return Err(BackendError);
        }
        let source = format!("/proc/self/fd/{}", network.file.as_raw_fd());
        mount_bind(source, &self.file).map_err(|_| BackendError)?;
        let f = checked_file(&self.file)?;
        let mount = unique_mount(&f)?;
        let next = AnchorIdentity {
            mount: Some(mount),
            ..a
        };
        self.open(next, expected)?;
        Ok(next)
    }
    pub(crate) fn open(
        &self,
        a: AnchorIdentity,
        expected: (u64, u64),
    ) -> Result<PinnedNetwork, BackendError> {
        self.verify_directory(a)?;
        let f = checked_file(&self.file)?;
        let id = unique_mount(&f)?;
        if a.mount != Some(id) || id == a.parent_mount {
            return Err(BackendError);
        }
        let mut forbidden = vec![ns_identity(Path::new("/proc/self/ns/net"))?];
        if !self.fixture {
            forbidden.push(ns_identity(Path::new("/proc/1/ns/net"))?);
        }
        PinnedNetwork::capture(f, expected, &forbidden)
    }
    // Called only after a durable Releasing checkpoint and proof of an
    // empty owned scope. A pre-checkpoint ambiguous mount is never adopted.
    pub(crate) fn remove(
        &self,
        a: AnchorIdentity,
        expected: (u64, u64),
        marker: &str,
    ) -> Result<(), BackendError> {
        let dir = self.verify_directory(a)?;
        match fs::symlink_metadata(&self.file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(BackendError),
            Ok(_) => {}
        }
        if self.verify_placeholder(a).is_err() {
            let network = self.open(a, expected)?;
            // No route activation exists yet. Retain or reconstruct the
            // exact deny-only guard before removing the last durable pin.
            network.quarantine(marker)?;
            self.open(a, expected)?;
            drop(network);
            // No lazy or force unmount, no recursive cleanup.
            unmount(&self.file, UnmountFlags::empty()).map_err(|_| BackendError)?;
        }
        self.verify_placeholder(a)?;
        fs::remove_file(&self.file).map_err(|_| BackendError)?;
        dir.sync_all().map_err(|_| BackendError)?;
        Ok(())
    }
}
