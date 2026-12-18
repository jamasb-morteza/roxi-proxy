use super::{discovery, launcher_resolution};
use crate::{
    paths::AppPaths,
    providers::{
        adapters::private_files,
        dto::{
            InstallManagedLauncherInput, LauncherResolutionReport, ManagedLauncherPolicyManifest,
            ManagedLauncherPreview, ManagedLauncherReconcileReport, ManagedLauncherRecordDto,
            ManagedLauncherStatusReport, RestoreManagedLauncherInput,
        },
        errors::ProviderError,
        models::{
            ApplicationId, ApplicationMode, FileIdentityStamp, LauncherDriftState,
            MANAGED_APP_ID_KEY, MANAGED_GENERATION_KEY, MANAGED_LAUNCHER_LEDGER_SCHEMA_VERSION,
            MANAGED_MANIFEST_HASH_KEY, MANAGED_MARKER_KEY, MAX_DESKTOP_FILE_BYTES,
            MAX_MANAGED_LAUNCHERS, ManagedLauncherPhase, ResolutionStatus, SingleInstanceRisk,
            SingleInstanceStrategy, escape_desktop_exec_arg,
        },
        repositories::SqliteProfiles,
    },
};
use ring::digest::{SHA256, digest};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};
use tempfile::TempDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerRecord {
    application_id: String,
    generation: u64,
    phase: ManagedLauncherPhase,
    target_desktop_path: String,
    source_desktop_path: String,
    original_existed_at_target: bool,
    original_sha256: Option<String>,
    #[serde(default)]
    original_desktop_stamp: Option<FileIdentityStamp>,
    backup_filename: Option<String>,
    installed_sha256: String,
    manifest: ManagedLauncherPolicyManifest,
}

struct PreviewArtifacts {
    target_path: PathBuf,
    backup_bytes: Vec<u8>,
    managed_bytes: Vec<u8>,
    original_desktop_stamp: Option<FileIdentityStamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerPayload {
    next_generation: u64,
    records: Vec<LedgerRecord>,
}

impl Default for LedgerPayload {
    fn default() -> Self {
        Self {
            next_generation: 1,
            records: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerEnvelope {
    schema_version: u32,
    payload_sha256: String,
    payload: LedgerPayload,
}

struct LedgerLock {
    _file: File,
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        let _ = flock(&self._file, FlockOperation::Unlock);
    }
}

pub(crate) struct DesktopLaunchMetadata {
    pub raw_exec_tokens: Vec<String>,
    pub icon: Option<String>,
    pub app_name: Option<String>,
    pub working_directory: Option<String>,
    pub desktop_file: Option<String>,
}

pub(crate) struct OriginalDesktopResolution {
    pub identity: LauncherResolutionReport,
    pub launch_meta: DesktopLaunchMetadata,
    pub _overlay_guard: Option<TempDir>,
    pub effective_roots: Vec<PathBuf>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

fn app_paths_home_and_data_home(paths: &AppPaths) -> Result<(&Path, &Path), ProviderError> {
    let home = paths
        .bin_dir()
        .parent()
        .and_then(Path::parent)
        .ok_or(ProviderError::InvalidField("home"))?;
    let data_home = paths
        .data_dir()
        .parent()
        .ok_or(ProviderError::InvalidField("data_home"))?;
    Ok((home, data_home))
}

fn ledger_root(paths: &AppPaths) -> PathBuf {
    paths.data_dir().join("managed-launchers")
}

fn backups_dir(paths: &AppPaths) -> PathBuf {
    ledger_root(paths).join("backups")
}

fn ledger_file_path(paths: &AppPaths) -> PathBuf {
    ledger_root(paths).join("ledger.json")
}

fn lock_file_path(paths: &AppPaths) -> PathBuf {
    ledger_root(paths).join("ledger.lock")
}

fn acquire_ledger_lock(paths: &AppPaths) -> Result<LedgerLock, ProviderError> {
    private_files::secure_directory(paths.data_dir())?;
    let root = ledger_root(paths);
    private_files::secure_directory(&root)?;
    private_files::secure_directory(&backups_dir(paths))?;
    let lock_path = lock_file_path(paths);
    let fd = open(
        &lock_path,
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| ProviderError::Storage)?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| ProviderError::Storage)?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(ProviderError::Storage);
    }
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(LedgerLock { _file: file }),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(ProviderError::Busy),
        Err(_) => Err(ProviderError::Storage),
    }
}

fn load_ledger_if_exists(paths: &AppPaths) -> Result<(LedgerPayload, bool), ProviderError> {
    let root = ledger_root(paths);
    match fs::symlink_metadata(&root) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((LedgerPayload::default(), false)),
        Err(_) => return Err(ProviderError::Storage),
        Ok(_) => private_files::existing_directory(&root)?,
    }
    let file_path = ledger_file_path(paths);
    if !private_files::check_file(&file_path)? {
        return Ok((LedgerPayload::default(), false));
    }
    let file = private_files::read_private(&file_path)?;
    let mut raw = Vec::new();
    file.take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::Storage)?;
    if raw.len() > 4 * 1024 * 1024 {
        return Err(ProviderError::Storage);
    }
    let env: LedgerEnvelope = serde_json::from_slice(&raw).map_err(|_| ProviderError::Storage)?;
    if env.schema_version != MANAGED_LAUNCHER_LEDGER_SCHEMA_VERSION {
        return Err(ProviderError::Schema);
    }
    let payload_value = serde_json::to_value(&env.payload).map_err(|_| ProviderError::Storage)?;
    let payload_bytes = serde_json::to_vec(&payload_value).map_err(|_| ProviderError::Storage)?;
    if sha256_hex(&payload_bytes) != env.payload_sha256 {
        return Err(ProviderError::Storage);
    }
    if env.payload.next_generation == 0 || env.payload.records.len() > MAX_MANAGED_LAUNCHERS {
        return Err(ProviderError::Storage);
    }
    Ok((env.payload, true))
}

fn save_ledger(paths: &AppPaths, payload: &LedgerPayload) -> Result<(), ProviderError> {
    let root = ledger_root(paths);
    private_files::existing_directory(&root)?;
    let payload_value = serde_json::to_value(payload).map_err(|_| ProviderError::Storage)?;
    let payload_bytes = serde_json::to_vec(&payload_value).map_err(|_| ProviderError::Storage)?;
    let envelope = LedgerEnvelope {
        schema_version: MANAGED_LAUNCHER_LEDGER_SCHEMA_VERSION,
        payload_sha256: sha256_hex(&payload_bytes),
        payload: payload.clone(),
    };
    let encoded = serde_json::to_vec_pretty(&envelope).map_err(|_| ProviderError::Storage)?;
    let tmp = root.join(format!("ledger.json.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut file = File::from(
        open(
            &tmp,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|_| ProviderError::Storage)?,
    );
    if file.write_all(&encoded).is_err() || file.sync_all().is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(ProviderError::Storage);
    }
    drop(file);
    if fs::rename(&tmp, ledger_file_path(paths)).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(ProviderError::Storage);
    }
    private_files::sync_dir(&root)
}

fn write_atomic_file_bytes(
    target: &Path,
    bytes: &[u8],
    mode: u32,
    tmp_name: &str,
) -> Result<(), ProviderError> {
    let parent = target.parent().ok_or(ProviderError::Storage)?;
    let tmp = parent.join(tmp_name);
    let _ = fs::remove_file(&tmp);
    let mut file = File::from(
        open(
            &tmp,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(mode),
        )
        .map_err(|_| ProviderError::Storage)?,
    );
    if file.write_all(bytes).is_err() || file.sync_all().is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(ProviderError::Storage);
    }
    drop(file);
    if fs::rename(&tmp, target).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(ProviderError::Storage);
    }
    private_files::sync_dir(parent)
}

fn read_desktop_regular_bytes(path: &Path) -> Result<Option<Vec<u8>>, ProviderError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ProviderError::Storage),
        Ok(m) if !m.is_file() => return Err(ProviderError::Storage),
        Ok(_) => {}
    }
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ProviderError::Storage)?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| ProviderError::Storage)?;
    if !meta.is_file() || meta.len() > MAX_DESKTOP_FILE_BYTES as u64 {
        return Err(ProviderError::Storage);
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_DESKTOP_FILE_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| ProviderError::Storage)?;
    if data.len() > MAX_DESKTOP_FILE_BYTES {
        return Err(ProviderError::Storage);
    }
    Ok(Some(data))
}

fn ensure_safe_desktop_parent(target: &Path, user_apps_root: &Path) -> Result<(), ProviderError> {
    let parent = target.parent().ok_or(ProviderError::Storage)?;
    if !parent.starts_with(user_apps_root) {
        return Err(ProviderError::Storage);
    }
    let mut cur = PathBuf::new();
    for comp in user_apps_root.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|_| ProviderError::Storage)?;
            }
            Err(_) => return Err(ProviderError::Storage),
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                return Err(ProviderError::Storage);
            }
            Ok(_) => {}
        }
    }
    let rel_parent = parent
        .strip_prefix(user_apps_root)
        .map_err(|_| ProviderError::Storage)?;
    for comp in rel_parent.components() {
        match comp {
            Component::Normal(part) => cur.push(part),
            _ => return Err(ProviderError::Storage),
        }
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|_| ProviderError::Storage)?;
            }
            Err(_) => return Err(ProviderError::Storage),
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                return Err(ProviderError::Storage);
            }
            Ok(_) => {}
        }
    }
    Ok(())
}

fn open_store_if_present(paths: &AppPaths) -> Result<Option<SqliteProfiles>, ProviderError> {
    match fs::symlink_metadata(paths.data_dir()) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ProviderError::Storage),
        Ok(m) if !m.is_dir() => return Err(ProviderError::Storage),
        Ok(_) => {}
    }
    match fs::symlink_metadata(paths.data_dir().join("profiles")) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ProviderError::Storage),
        Ok(_) => {}
    }
    match SqliteProfiles::open_existing(paths.data_dir()) {
        Ok(store) => Ok(Some(store)),
        Err(ProviderError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

fn map_single_instance_strategy(
    risk: SingleInstanceRisk,
    blocking_reasons: &mut Vec<&'static str>,
) -> SingleInstanceStrategy {
    match risk {
        SingleInstanceRisk::DedicatedBinary => SingleInstanceStrategy::DedicatedBinaryAllowed,
        SingleInstanceRisk::IsolatedByProfile => SingleInstanceStrategy::IsolatedProfileAllowed,
        SingleInstanceRisk::IsolatedByPayload => SingleInstanceStrategy::IsolatedPayloadAllowed,
        SingleInstanceRisk::DbusActivatableBypass => SingleInstanceStrategy::DbusActivationDisabled,
        SingleInstanceRisk::SharedDefaultProfile => {
            blocking_reasons.push("SHARED_DEFAULT_PROFILE_REQUIRES_ISOLATION");
            SingleInstanceStrategy::BlockedSharedDefaultProfile
        }
        SingleInstanceRisk::UnknownSharedHost => {
            blocking_reasons.push("AMBIGUOUS_SHARED_EXECUTABLE");
            SingleInstanceStrategy::BlockedAmbiguousSharedHost
        }
    }
}

fn compute_target_desktop_path(
    user_apps_root: &Path,
    roots: &[PathBuf],
    source_desktop_path: &Path,
) -> Result<PathBuf, ProviderError> {
    let rel = roots
        .iter()
        .find_map(|root| source_desktop_path.strip_prefix(root).ok())
        .ok_or(ProviderError::Storage)?;
    if rel.as_os_str().is_empty()
        || rel.components().any(|c| !matches!(c, Component::Normal(_)))
        || !rel
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("desktop"))
    {
        return Err(ProviderError::Storage);
    }
    Ok(user_apps_root.join(rel))
}

fn build_managed_exec_line(
    roxiproxy_bin: &Path,
    app_id: &str,
    generation: u64,
    field_codes: &[String],
) -> Result<String, ProviderError> {
    let bin_str = roxiproxy_bin
        .to_str()
        .ok_or(ProviderError::InvalidField("roxiproxy_executable"))?;
    let mut parts = vec![
        escape_desktop_exec_arg(bin_str)?,
        "application".to_owned(),
        "guarded-launch".to_owned(),
        escape_desktop_exec_arg(app_id)?,
        "--generation".to_owned(),
        generation.to_string(),
    ];
    let safe_codes: Vec<&str> = field_codes
        .iter()
        .map(String::as_str)
        .filter(|c| matches!(*c, "%f" | "%F" | "%u" | "%U" | "%i" | "%c" | "%k"))
        .collect();
    if !safe_codes.is_empty() {
        parts.push("--".to_owned());
        for code in safe_codes {
            parts.push(code.to_owned());
        }
    }
    Ok(parts.join(" "))
}

struct RenderedDesktop {
    bytes: Vec<u8>,
    exec_line: String,
    stripped_actions: usize,
    dbus_disabled: bool,
}

fn render_managed_desktop(
    source_bytes: &[u8],
    roxiproxy_bin: &Path,
    app_id: &str,
    generation: u64,
    field_codes: &[String],
    manifest_sha256: &str,
) -> Result<RenderedDesktop, ProviderError> {
    let text = std::str::from_utf8(source_bytes).map_err(|_| ProviderError::Storage)?;
    let exec_line = build_managed_exec_line(roxiproxy_bin, app_id, generation, field_codes)?;
    let mut in_main = false;
    let mut seen_main = false;
    let mut stripped_actions = 0usize;
    let mut dbus_disabled = false;
    let mut main_lines = Vec::new();

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if trimmed == "[Desktop Entry]" {
                in_main = true;
                seen_main = true;
            } else {
                in_main = false;
                if trimmed.starts_with("[Desktop Action ") {
                    stripped_actions += 1;
                }
            }
            continue;
        }
        if !in_main || trimmed.is_empty() {
            continue;
        }
        if let Some((key_raw, val_raw)) = raw_line.split_once('=') {
            let key = key_raw.trim();
            if matches!(
                key,
                "Exec"
                    | "Actions"
                    | MANAGED_MARKER_KEY
                    | MANAGED_APP_ID_KEY
                    | MANAGED_GENERATION_KEY
                    | MANAGED_MANIFEST_HASH_KEY
            ) {
                continue;
            }
            if key == "DBusActivatable" {
                if val_raw.trim().eq_ignore_ascii_case("true") {
                    dbus_disabled = true;
                }
                continue;
            }
        }
        main_lines.push(raw_line.to_owned());
    }

    if !seen_main {
        return Err(ProviderError::InvalidField("desktop_entry"));
    }

    let mut out = String::with_capacity(source_bytes.len() + 512);
    out.push_str("[Desktop Entry]\n");
    for line in main_lines {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&format!("Exec={exec_line}\n"));
    if dbus_disabled {
        out.push_str("DBusActivatable=false\n");
    }
    out.push_str(&format!("{MANAGED_MARKER_KEY}=true\n"));
    out.push_str(&format!("{MANAGED_APP_ID_KEY}={app_id}\n"));
    out.push_str(&format!("{MANAGED_GENERATION_KEY}={generation}\n"));
    out.push_str(&format!("{MANAGED_MANIFEST_HASH_KEY}={manifest_sha256}\n"));

    Ok(RenderedDesktop {
        bytes: out.into_bytes(),
        exec_line,
        stripped_actions,
        dbus_disabled,
    })
}

#[derive(Serialize)]
struct ManifestHashInput<'a> {
    schema_version: u32,
    application_id: &'a str,
    application_revision: u64,
    group_id: &'a Option<String>,
    group_revision: Option<u64>,
    effective_source: &'a str,
    profile_id: &'a Option<String>,
    profile_revision: Option<u64>,
    mode: ApplicationMode,
    compatibility: crate::providers::models::ApplicationCompatibility,
    identity_review_digest: &'a str,
    instance_fingerprint: &'a str,
    single_instance_risk: SingleInstanceRisk,
    single_instance_strategy: SingleInstanceStrategy,
    preserved_field_codes: &'a [String],
    dbus_activation_disabled: bool,
    stripped_desktop_actions: usize,
    env_policy_initialized: bool,
}

fn has_managed_marker(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        text.lines()
            .any(|l| l.trim() == format!("{MANAGED_MARKER_KEY}=true"))
    })
}

fn build_preview_with_ledger(
    paths: &AppPaths,
    roots: &[PathBuf],
    app_id: &str,
    path_env: Option<&str>,
    ledger: &LedgerPayload,
) -> Result<(ManagedLauncherPreview, Option<PreviewArtifacts>), ProviderError> {
    let id = ApplicationId::parse(app_id)?;
    let (home, data_home) = app_paths_home_and_data_home(paths)?;
    let user_apps_root = data_home.join("applications");
    let mut blocking_reasons = Vec::new();

    if let Some(rec) = ledger
        .records
        .iter()
        .find(|r| r.application_id == id.as_str())
    {
        match rec.phase {
            ManagedLauncherPhase::PendingInstall | ManagedLauncherPhase::PendingRestore => {
                blocking_reasons.push("PENDING_LAUNCHER_RECOVERY");
            }
            ManagedLauncherPhase::Installed => {
                blocking_reasons.push("ALREADY_ROXIPROXY_MANAGED");
            }
            ManagedLauncherPhase::Restored => {}
        }
    }

    if id.as_str().starts_with("exec:") {
        blocking_reasons.push("NON_DESKTOP_APPLICATION");
        return Ok((
            ManagedLauncherPreview {
                schema_version: 1,
                application_id: id.as_str().to_owned(),
                installable: false,
                blocking_reasons,
                target_desktop_path: None,
                source_desktop_path: None,
                original_exists_at_target: false,
                generated_desktop_sha256: None,
                generated_exec_preview: None,
                policy_manifest: None,
                execution_authorized: false,
                managed_launcher: false,
            },
            None,
        ));
    }

    let identity = launcher_resolution::resolve_application_identity_from_roots(
        home,
        roots,
        id.as_str(),
        path_env,
    )?;
    let Some(source_desktop_str) = identity.xdg_identity.desktop_file.clone() else {
        blocking_reasons.push("NON_DESKTOP_APPLICATION");
        return Ok((
            ManagedLauncherPreview {
                schema_version: 1,
                application_id: id.as_str().to_owned(),
                installable: false,
                blocking_reasons,
                target_desktop_path: None,
                source_desktop_path: None,
                original_exists_at_target: false,
                generated_desktop_sha256: None,
                generated_exec_preview: None,
                policy_manifest: None,
                execution_authorized: false,
                managed_launcher: false,
            },
            None,
        ));
    };

    if !matches!(
        identity.status,
        ResolutionStatus::Resolved | ResolutionStatus::ResolvedWithWarnings
    ) || !identity.real_executable_safe
    {
        blocking_reasons.push("LAUNCHER_IDENTITY_BLOCKED");
    }

    let single_instance_strategy = map_single_instance_strategy(
        identity.instance_separation.single_instance_risk,
        &mut blocking_reasons,
    );

    let source_path = PathBuf::from(&source_desktop_str);
    let source_bytes = read_desktop_regular_bytes(&source_path)?.ok_or(ProviderError::NotFound)?;
    let target_path = compute_target_desktop_path(&user_apps_root, roots, &source_path)?;
    let target_bytes = if target_path == source_path {
        Some(source_bytes.clone())
    } else {
        read_desktop_regular_bytes(&target_path)?
    };
    let original_exists_at_target = target_bytes.is_some();
    if target_bytes.as_deref().is_some_and(has_managed_marker)
        && !blocking_reasons.contains(&"ALREADY_ROXIPROXY_MANAGED")
    {
        blocking_reasons.push("ALREADY_ROXIPROXY_MANAGED");
    }

    let policy_manifest = match open_store_if_present(paths)? {
        Some(store) if store.applications_enabled()? => {
            let env_policy_initialized = store.application_environment_enabled()?;
            match store.application_effective_policy_snapshot(&id) {
                Ok(snapshot) => {
                    if let Some(policy) = snapshot.effective_policy() {
                        if matches!(
                            policy.mode,
                            ApplicationMode::NetworkProxy | ApplicationMode::WholeDevice
                        ) {
                            blocking_reasons.push("UNSUPPORTED_ROUTING_MODE");
                        }
                        if policy.mode != ApplicationMode::Direct {
                            match &snapshot.profile {
                                Some(prof) if Some(prof.revision) == policy.profile_revision => {}
                                _ => blocking_reasons.push("STALE_PROFILE_REVISION"),
                            }
                        }
                        let preview_gen = ledger.next_generation;
                        let prelim = render_managed_desktop(
                            &source_bytes,
                            &paths.executable(),
                            id.as_str(),
                            preview_gen,
                            &identity.xdg_identity.field_codes,
                            &"0".repeat(64),
                        )?;
                        let group_id = snapshot.group.as_ref().map(|g| g.id.as_str().to_owned());
                        let group_revision = snapshot.group.as_ref().map(|g| g.revision);
                        let effective_source = snapshot
                            .effective_source()
                            .unwrap_or("application")
                            .to_owned();
                        let profile_id = policy.profile_id.as_ref().map(|p| p.as_str().to_owned());
                        let hash_input = ManifestHashInput {
                            schema_version: 1,
                            application_id: id.as_str(),
                            application_revision: snapshot.application.revision,
                            group_id: &group_id,
                            group_revision,
                            effective_source: &effective_source,
                            profile_id: &profile_id,
                            profile_revision: policy.profile_revision,
                            mode: policy.mode,
                            compatibility: policy.compatibility,
                            identity_review_digest: &identity.review_digest,
                            instance_fingerprint: &identity
                                .instance_separation
                                .instance_fingerprint,
                            single_instance_risk: identity.instance_separation.single_instance_risk,
                            single_instance_strategy,
                            preserved_field_codes: &identity.xdg_identity.field_codes,
                            dbus_activation_disabled: prelim.dbus_disabled,
                            stripped_desktop_actions: prelim.stripped_actions,
                            env_policy_initialized,
                        };
                        let manifest_sha256 = sha256_hex(
                            &serde_json::to_vec(&hash_input).map_err(|_| ProviderError::Storage)?,
                        );
                        Some(ManagedLauncherPolicyManifest {
                            schema_version: 1,
                            application_id: id.as_str().to_owned(),
                            application_revision: snapshot.application.revision,
                            group_id,
                            group_revision,
                            effective_source,
                            profile_id,
                            profile_revision: policy.profile_revision,
                            mode: policy.mode,
                            compatibility: policy.compatibility,
                            identity_review_digest: identity.review_digest.clone(),
                            instance_fingerprint: identity
                                .instance_separation
                                .instance_fingerprint
                                .clone(),
                            single_instance_risk: identity.instance_separation.single_instance_risk,
                            single_instance_strategy,
                            preserved_field_codes: identity.xdg_identity.field_codes.clone(),
                            dbus_activation_disabled: prelim.dbus_disabled,
                            stripped_desktop_actions: prelim.stripped_actions,
                            env_policy_initialized,
                            manifest_sha256,
                        })
                    } else {
                        blocking_reasons.push("EXPLICIT_POLICY_REQUIRED");
                        None
                    }
                }
                Err(ProviderError::NotFound) => {
                    blocking_reasons.push("APPLICATION_NOT_SAVED");
                    None
                }
                Err(err) => return Err(err),
            }
        }
        Some(_) | None => {
            blocking_reasons.push("APPLICATION_NOT_SAVED");
            None
        }
    };

    let (generated_sha, exec_preview, artifacts) = if let Some(ref manifest) = policy_manifest {
        let rendered = render_managed_desktop(
            &source_bytes,
            &paths.executable(),
            id.as_str(),
            ledger.next_generation,
            &identity.xdg_identity.field_codes,
            &manifest.manifest_sha256,
        )?;
        let sha = sha256_hex(&rendered.bytes);
        let original_backup_bytes = target_bytes.unwrap_or_default();
        (
            Some(sha),
            Some(rendered.exec_line),
            Some(PreviewArtifacts {
                target_path: target_path.clone(),
                backup_bytes: original_backup_bytes,
                managed_bytes: rendered.bytes,
                original_desktop_stamp: identity.xdg_identity.desktop_stamp.clone(),
            }),
        )
    } else {
        (None, None, None)
    };

    let installable = blocking_reasons.is_empty() && policy_manifest.is_some();
    Ok((
        ManagedLauncherPreview {
            schema_version: 1,
            application_id: id.as_str().to_owned(),
            installable,
            blocking_reasons,
            target_desktop_path: Some(target_path.to_string_lossy().into_owned()),
            source_desktop_path: Some(source_desktop_str),
            original_exists_at_target,
            generated_desktop_sha256: generated_sha,
            generated_exec_preview: exec_preview,
            policy_manifest,
            execution_authorized: false,
            managed_launcher: false,
        },
        artifacts,
    ))
}

pub fn preview_managed_launcher(
    paths: &AppPaths,
    app_id: &str,
) -> Result<ManagedLauncherPreview, ProviderError> {
    let (home, data_home) = app_paths_home_and_data_home(paths)?;
    let roots = discovery::desktop_roots(home, data_home);
    let path_env = std::env::var("PATH").ok();
    preview_managed_launcher_with_roots(paths, &roots, app_id, path_env.as_deref())
}

pub fn preview_managed_launcher_with_roots(
    paths: &AppPaths,
    roots: &[PathBuf],
    app_id: &str,
    path_env: Option<&str>,
) -> Result<ManagedLauncherPreview, ProviderError> {
    let (ledger, _) = load_ledger_if_exists(paths)?;
    let (preview, _) = build_preview_with_ledger(paths, roots, app_id, path_env, &ledger)?;
    Ok(preview)
}

fn drift_for_record(record: &LedgerRecord) -> LauncherDriftState {
    match record.phase {
        ManagedLauncherPhase::PendingInstall | ManagedLauncherPhase::PendingRestore => {
            LauncherDriftState::PendingRecovery
        }
        ManagedLauncherPhase::Restored => LauncherDriftState::NotInstalled,
        ManagedLauncherPhase::Installed => {
            match read_desktop_regular_bytes(Path::new(&record.target_desktop_path)) {
                Ok(None) => LauncherDriftState::MissingOnDisk,
                Ok(Some(bytes)) => {
                    if sha256_hex(&bytes) == record.installed_sha256 {
                        LauncherDriftState::MatchesInstalled
                    } else {
                        LauncherDriftState::ExternallyModified
                    }
                }
                Err(_) => LauncherDriftState::ExternallyModified,
            }
        }
    }
}

pub fn list_managed_launchers(
    paths: &AppPaths,
) -> Result<ManagedLauncherStatusReport, ProviderError> {
    let (ledger, initialized) = load_ledger_if_exists(paths)?;
    let mut pending_recovery_count = 0usize;
    let mut records = Vec::with_capacity(ledger.records.len());
    for rec in &ledger.records {
        let drift = drift_for_record(rec);
        if drift == LauncherDriftState::PendingRecovery {
            pending_recovery_count += 1;
        }
        records.push(ManagedLauncherRecordDto {
            application_id: rec.application_id.clone(),
            generation: rec.generation,
            phase: rec.phase,
            drift,
            target_desktop_path: rec.target_desktop_path.clone(),
            source_desktop_path: rec.source_desktop_path.clone(),
            original_existed_at_target: rec.original_existed_at_target,
            original_sha256: rec.original_sha256.clone(),
            installed_sha256: rec.installed_sha256.clone(),
            manifest: rec.manifest.clone(),
        });
    }
    Ok(ManagedLauncherStatusReport {
        schema_version: 1,
        ledger_initialized: initialized,
        next_generation: ledger.next_generation,
        pending_recovery_count,
        records,
    })
}

pub fn install_managed_launcher_with_roots(
    paths: &AppPaths,
    roots: &[PathBuf],
    input: &InstallManagedLauncherInput,
    path_env: Option<&str>,
) -> Result<ManagedLauncherRecordDto, ProviderError> {
    if !input.consent {
        return Err(ProviderError::ConsentRequired);
    }
    let id = ApplicationId::parse(&input.application_id)?;
    let _lock = acquire_ledger_lock(paths)?;
    let (mut ledger, _) = load_ledger_if_exists(paths)?;

    if ledger.records.iter().any(|r| {
        r.application_id == id.as_str()
            && matches!(
                r.phase,
                ManagedLauncherPhase::Installed
                    | ManagedLauncherPhase::PendingInstall
                    | ManagedLauncherPhase::PendingRestore
            )
    }) {
        return Err(ProviderError::Conflict);
    }
    if ledger.records.len() >= MAX_MANAGED_LAUNCHERS
        && !ledger
            .records
            .iter()
            .any(|r| r.application_id == id.as_str() && r.phase == ManagedLauncherPhase::Restored)
    {
        return Err(ProviderError::Capacity);
    }

    let (preview, artifacts) =
        build_preview_with_ledger(paths, roots, id.as_str(), path_env, &ledger)?;
    if !preview.installable {
        return Err(ProviderError::Conflict);
    }
    let manifest = preview.policy_manifest.ok_or(ProviderError::Conflict)?;
    if manifest.application_revision != input.expected_application_revision
        || manifest.identity_review_digest != input.expected_identity_digest
        || manifest.manifest_sha256 != input.expected_manifest_sha256
    {
        return Err(ProviderError::Conflict);
    }
    let PreviewArtifacts {
        target_path,
        backup_bytes,
        managed_bytes,
        original_desktop_stamp,
    } = artifacts.ok_or(ProviderError::Conflict)?;
    let generation = ledger.next_generation;
    ledger.next_generation = ledger
        .next_generation
        .checked_add(1)
        .ok_or(ProviderError::Capacity)?;

    let (backup_filename, original_sha256) = if preview.original_exists_at_target {
        let orig_sha = sha256_hex(&backup_bytes);
        let id_hash = sha256_hex(id.as_str().as_bytes());
        let fname = format!("{}-g{generation}.desktop.bak", &id_hash[..16]);
        let bak_path = backups_dir(paths).join(&fname);
        write_atomic_file_bytes(&bak_path, &backup_bytes, 0o600, &format!("{fname}.tmp"))?;
        let written = read_desktop_regular_bytes(&bak_path)?.ok_or(ProviderError::Storage)?;
        if sha256_hex(&written) != orig_sha {
            return Err(ProviderError::Storage);
        }
        (Some(fname), Some(orig_sha))
    } else {
        (None, None)
    };

    let installed_sha256 = sha256_hex(&managed_bytes);
    let source_desktop_path = preview.source_desktop_path.ok_or(ProviderError::Storage)?;
    let pending_record = LedgerRecord {
        application_id: id.as_str().to_owned(),
        generation,
        phase: ManagedLauncherPhase::PendingInstall,
        target_desktop_path: target_path.to_string_lossy().into_owned(),
        source_desktop_path: source_desktop_path.clone(),
        original_existed_at_target: preview.original_exists_at_target,
        original_sha256: original_sha256.clone(),
        original_desktop_stamp,
        backup_filename: backup_filename.clone(),
        installed_sha256: installed_sha256.clone(),
        manifest: manifest.clone(),
    };

    if let Some(pos) = ledger
        .records
        .iter()
        .position(|r| r.application_id == id.as_str())
    {
        ledger.records[pos] = pending_record;
    } else {
        ledger.records.push(pending_record);
    }
    save_ledger(paths, &ledger)?;

    let (_, data_home) = app_paths_home_and_data_home(paths)?;
    let user_apps_root = data_home.join("applications");
    ensure_safe_desktop_parent(&target_path, &user_apps_root)?;
    write_atomic_file_bytes(
        &target_path,
        &managed_bytes,
        0o644,
        &format!(".roxiproxy.tmp.{generation}"),
    )?;

    let on_disk = read_desktop_regular_bytes(&target_path)?.ok_or(ProviderError::Storage)?;
    if sha256_hex(&on_disk) != installed_sha256 {
        return Err(ProviderError::Storage);
    }

    let pos = ledger
        .records
        .iter()
        .position(|r| r.application_id == id.as_str() && r.generation == generation)
        .ok_or(ProviderError::Storage)?;
    ledger.records[pos].phase = ManagedLauncherPhase::Installed;
    save_ledger(paths, &ledger)?;

    Ok(ManagedLauncherRecordDto {
        application_id: id.as_str().to_owned(),
        generation,
        phase: ManagedLauncherPhase::Installed,
        drift: LauncherDriftState::MatchesInstalled,
        target_desktop_path: target_path.to_string_lossy().into_owned(),
        source_desktop_path,
        original_existed_at_target: preview.original_exists_at_target,
        original_sha256,
        installed_sha256,
        manifest,
    })
}

pub fn restore_managed_launcher(
    paths: &AppPaths,
    input: &RestoreManagedLauncherInput,
) -> Result<ManagedLauncherRecordDto, ProviderError> {
    if !input.consent {
        return Err(ProviderError::ConsentRequired);
    }
    let id = ApplicationId::parse(&input.application_id)?;
    let _lock = acquire_ledger_lock(paths)?;
    let (mut ledger, initialized) = load_ledger_if_exists(paths)?;
    if !initialized {
        return Err(ProviderError::NotFound);
    }
    let pos = ledger
        .records
        .iter()
        .position(|r| r.application_id == id.as_str())
        .ok_or(ProviderError::NotFound)?;

    if ledger.records[pos].phase != ManagedLauncherPhase::Installed
        || ledger.records[pos].generation != input.expected_generation
    {
        return Err(ProviderError::Conflict);
    }

    let target_path = PathBuf::from(&ledger.records[pos].target_desktop_path);
    let current_bytes = read_desktop_regular_bytes(&target_path)?;
    match &current_bytes {
        Some(bytes) => {
            if sha256_hex(bytes) != ledger.records[pos].installed_sha256
                && !input.force_overwrite_modified
            {
                return Err(ProviderError::Conflict);
            }
        }
        None if !input.force_overwrite_modified => return Err(ProviderError::Conflict),
        None => {}
    }

    let backup_bytes = if ledger.records[pos].original_existed_at_target {
        let fname = ledger.records[pos]
            .backup_filename
            .as_deref()
            .ok_or(ProviderError::Storage)?;
        let expected_sha = ledger.records[pos]
            .original_sha256
            .as_deref()
            .ok_or(ProviderError::Storage)?;
        let bytes = read_desktop_regular_bytes(&backups_dir(paths).join(fname))?
            .ok_or(ProviderError::Storage)?;
        if sha256_hex(&bytes) != expected_sha {
            return Err(ProviderError::Storage);
        }
        Some(bytes)
    } else {
        None
    };

    ledger.records[pos].phase = ManagedLauncherPhase::PendingRestore;
    save_ledger(paths, &ledger)?;

    let (_, data_home) = app_paths_home_and_data_home(paths)?;
    let user_apps_root = data_home.join("applications");
    if let Some(orig) = backup_bytes {
        ensure_safe_desktop_parent(&target_path, &user_apps_root)?;
        write_atomic_file_bytes(
            &target_path,
            &orig,
            0o644,
            &format!(".roxiproxy.restore.tmp.{}", ledger.records[pos].generation),
        )?;
        let verified = read_desktop_regular_bytes(&target_path)?.ok_or(ProviderError::Storage)?;
        if sha256_hex(&verified) != sha256_hex(&orig) {
            return Err(ProviderError::Storage);
        }
    } else if current_bytes.is_some() {
        fs::remove_file(&target_path).map_err(|_| ProviderError::Storage)?;
        if let Some(parent) = target_path.parent() {
            private_files::sync_dir(parent)?;
        }
    }

    if let Some(fname) = ledger.records[pos].backup_filename.take() {
        let _ = fs::remove_file(backups_dir(paths).join(fname));
        let _ = private_files::sync_dir(&backups_dir(paths));
    }
    ledger.records[pos].phase = ManagedLauncherPhase::Restored;
    save_ledger(paths, &ledger)?;

    let rec = &ledger.records[pos];
    Ok(ManagedLauncherRecordDto {
        application_id: rec.application_id.clone(),
        generation: rec.generation,
        phase: rec.phase,
        drift: LauncherDriftState::NotInstalled,
        target_desktop_path: rec.target_desktop_path.clone(),
        source_desktop_path: rec.source_desktop_path.clone(),
        original_existed_at_target: rec.original_existed_at_target,
        original_sha256: rec.original_sha256.clone(),
        installed_sha256: rec.installed_sha256.clone(),
        manifest: rec.manifest.clone(),
    })
}

fn cleanup_stale_tmp_desktops(dir: &Path, generation: u64) {
    for prefix in [
        format!(".roxiproxy.tmp.{generation}"),
        format!(".roxiproxy.restore.tmp.{generation}"),
    ] {
        let p = dir.join(prefix);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn reconcile_managed_launchers(
    paths: &AppPaths,
) -> Result<ManagedLauncherReconcileReport, ProviderError> {
    let _lock = acquire_ledger_lock(paths)?;
    let (mut ledger, initialized) = load_ledger_if_exists(paths)?;
    if !initialized {
        return Ok(ManagedLauncherReconcileReport {
            schema_version: 1,
            rolled_back_installs: Vec::new(),
            completed_restores: Vec::new(),
            unresolved_conflicts: Vec::new(),
        });
    }

    let (_, data_home) = app_paths_home_and_data_home(paths)?;
    let user_apps_root = data_home.join("applications");
    let mut rolled_back_installs = Vec::new();
    let mut completed_restores = Vec::new();
    let mut unresolved_conflicts = Vec::new();
    let mut remove_indices = Vec::new();

    for idx in 0..ledger.records.len() {
        let rec = &ledger.records[idx];
        let target_path = PathBuf::from(&rec.target_desktop_path);
        if let Some(parent) = target_path.parent() {
            cleanup_stale_tmp_desktops(parent, rec.generation);
        }

        match rec.phase {
            ManagedLauncherPhase::Installed | ManagedLauncherPhase::Restored => {}
            ManagedLauncherPhase::PendingInstall => {
                let disk = read_desktop_regular_bytes(&target_path);
                let disk_matches_safe = match &disk {
                    Ok(None) => true,
                    Ok(Some(b)) => {
                        let hash = sha256_hex(b);
                        hash == rec.installed_sha256 || Some(hash) == rec.original_sha256
                    }
                    Err(_) => false,
                };
                if !disk_matches_safe {
                    unresolved_conflicts.push(rec.application_id.clone());
                    continue;
                }
                if rec.original_existed_at_target {
                    let Some(fname) = rec.backup_filename.as_deref() else {
                        unresolved_conflicts.push(rec.application_id.clone());
                        continue;
                    };
                    let Ok(Some(bak_bytes)) =
                        read_desktop_regular_bytes(&backups_dir(paths).join(fname))
                    else {
                        unresolved_conflicts.push(rec.application_id.clone());
                        continue;
                    };
                    if Some(sha256_hex(&bak_bytes)) != rec.original_sha256 {
                        unresolved_conflicts.push(rec.application_id.clone());
                        continue;
                    }
                    if disk.is_ok_and(|d| {
                        d.as_deref().map(sha256_hex).as_deref() != rec.original_sha256.as_deref()
                    }) {
                        ensure_safe_desktop_parent(&target_path, &user_apps_root)?;
                        write_atomic_file_bytes(
                            &target_path,
                            &bak_bytes,
                            0o644,
                            &format!(".roxiproxy.restore.tmp.{}", rec.generation),
                        )?;
                    }
                } else if let Ok(Some(_)) = disk {
                    fs::remove_file(&target_path).map_err(|_| ProviderError::Storage)?;
                    if let Some(parent) = target_path.parent() {
                        private_files::sync_dir(parent)?;
                    }
                }
                if let Some(fname) = &rec.backup_filename {
                    let _ = fs::remove_file(backups_dir(paths).join(fname));
                }
                rolled_back_installs.push(rec.application_id.clone());
                remove_indices.push(idx);
            }
            ManagedLauncherPhase::PendingRestore => {
                let disk = read_desktop_regular_bytes(&target_path);
                let disk_matches_safe = match &disk {
                    Ok(None) => true,
                    Ok(Some(b)) => {
                        let hash = sha256_hex(b);
                        hash == rec.installed_sha256 || Some(hash) == rec.original_sha256
                    }
                    Err(_) => false,
                };
                if !disk_matches_safe {
                    unresolved_conflicts.push(rec.application_id.clone());
                    continue;
                }
                if rec.original_existed_at_target {
                    let Some(fname) = rec.backup_filename.as_deref() else {
                        unresolved_conflicts.push(rec.application_id.clone());
                        continue;
                    };
                    let Ok(Some(bak_bytes)) =
                        read_desktop_regular_bytes(&backups_dir(paths).join(fname))
                    else {
                        unresolved_conflicts.push(rec.application_id.clone());
                        continue;
                    };
                    if Some(sha256_hex(&bak_bytes)) != rec.original_sha256 {
                        unresolved_conflicts.push(rec.application_id.clone());
                        continue;
                    }
                    ensure_safe_desktop_parent(&target_path, &user_apps_root)?;
                    write_atomic_file_bytes(
                        &target_path,
                        &bak_bytes,
                        0o644,
                        &format!(".roxiproxy.restore.tmp.{}", rec.generation),
                    )?;
                } else if let Ok(Some(_)) = disk {
                    fs::remove_file(&target_path).map_err(|_| ProviderError::Storage)?;
                    if let Some(parent) = target_path.parent() {
                        private_files::sync_dir(parent)?;
                    }
                }
                if let Some(fname) = ledger.records[idx].backup_filename.take() {
                    let _ = fs::remove_file(backups_dir(paths).join(fname));
                }
                ledger.records[idx].phase = ManagedLauncherPhase::Restored;
                completed_restores.push(ledger.records[idx].application_id.clone());
            }
        }
    }

    for idx in remove_indices.into_iter().rev() {
        ledger.records.remove(idx);
    }
    save_ledger(paths, &ledger)?;
    let _ = private_files::sync_dir(&backups_dir(paths));

    Ok(ManagedLauncherReconcileReport {
        schema_version: 1,
        rolled_back_installs,
        completed_restores,
        unresolved_conflicts,
    })
}

pub(crate) fn read_desktop_launch_metadata(
    path: &Path,
) -> Result<DesktopLaunchMetadata, ProviderError> {
    let raw = read_desktop_regular_bytes(path)?.ok_or(ProviderError::NotFound)?;
    let text =
        std::str::from_utf8(&raw).map_err(|_| ProviderError::InvalidField("desktop_entry"))?;
    let main = text
        .split("[Desktop Entry]")
        .nth(1)
        .and_then(|s| s.split("\n[").next())
        .ok_or(ProviderError::InvalidField("desktop_entry"))?;
    let mut fields = BTreeMap::new();
    for line in main.lines() {
        if let Some((k, v)) = line.split_once('=') {
            fields.insert(k.trim(), v.trim());
        }
    }
    let exec_line = fields
        .get("Exec")
        .copied()
        .ok_or(ProviderError::InvalidField("desktop_entry"))?;
    if exec_line.contains(['\0', '\r', '\n']) {
        return Err(ProviderError::InvalidField("desktop_entry"));
    }
    let raw_exec_tokens = shlex::split(exec_line)
        .filter(|t| !t.is_empty() && t.len() <= 128)
        .ok_or(ProviderError::InvalidField("desktop_entry"))?;
    let app_name = fields
        .get("Name")
        .filter(|v| !v.is_empty())
        .map(|v| (*v).to_owned());
    let icon = fields
        .get("Icon")
        .filter(|v| !v.is_empty())
        .map(|v| (*v).to_owned());
    let working_directory = fields
        .get("Path")
        .filter(|v| !v.is_empty())
        .map(|v| (*v).to_owned());
    Ok(DesktopLaunchMetadata {
        raw_exec_tokens,
        icon,
        app_name,
        working_directory,
        desktop_file: Some(path.to_string_lossy().into_owned()),
    })
}

/// Resolves the original (un-managed) identity and raw `Exec` metadata for `app_id`.
/// If a managed launcher is currently installed on disk, verifies its hash and overlays
/// the backed-up original bytes (or skips the managed override root) hermetically in a
/// temporary root so launch resolution and environment assembly never recurse on `roxiproxy`.
pub(crate) fn resolve_original_context_for_launch(
    paths: &AppPaths,
    roots: &[PathBuf],
    app_id: &str,
    path_env: Option<&str>,
) -> Result<OriginalDesktopResolution, ProviderError> {
    let id = ApplicationId::parse(app_id)?;
    let (home, data_home) = app_paths_home_and_data_home(paths)?;
    let user_apps_root = data_home.join("applications");
    let (ledger, _) = load_ledger_if_exists(paths)?;

    let active_rec = ledger
        .records
        .iter()
        .find(|r| r.application_id == id.as_str());
    let mut overlay_guard: Option<TempDir> = None;
    let mut effective_roots = roots.to_vec();
    let mut stamp_override: Option<(PathBuf, FileIdentityStamp)> = None;

    if let Some(rec) = active_rec {
        match rec.phase {
            ManagedLauncherPhase::PendingInstall | ManagedLauncherPhase::PendingRestore => {
                return Err(ProviderError::Conflict);
            }
            ManagedLauncherPhase::Installed => {
                let target_path = PathBuf::from(&rec.target_desktop_path);
                let current =
                    read_desktop_regular_bytes(&target_path)?.ok_or(ProviderError::Conflict)?;
                if sha256_hex(&current) != rec.installed_sha256 {
                    return Err(ProviderError::Conflict);
                }
                if rec.original_existed_at_target {
                    let fname = rec
                        .backup_filename
                        .as_deref()
                        .ok_or(ProviderError::Storage)?;
                    let bak_bytes = read_desktop_regular_bytes(&backups_dir(paths).join(fname))?
                        .ok_or(ProviderError::Storage)?;
                    if Some(sha256_hex(&bak_bytes)) != rec.original_sha256 {
                        return Err(ProviderError::Storage);
                    }
                    let rel = target_path
                        .strip_prefix(&user_apps_root)
                        .map_err(|_| ProviderError::Storage)?;
                    let tmp = tempfile::tempdir().map_err(|_| ProviderError::Storage)?;
                    let overlay_apps = tmp.path().join("applications");
                    let overlay_file = overlay_apps.join(rel);
                    if let Some(p) = overlay_file.parent() {
                        fs::create_dir_all(p).map_err(|_| ProviderError::Storage)?;
                    }
                    fs::write(&overlay_file, &bak_bytes).map_err(|_| ProviderError::Storage)?;
                    if let Some(ref orig_stamp) = rec.original_desktop_stamp {
                        stamp_override = Some((overlay_file, orig_stamp.clone()));
                    }
                    effective_roots.retain(|r| *r != user_apps_root);
                    effective_roots.insert(0, overlay_apps);
                    overlay_guard = Some(tmp);
                } else {
                    effective_roots.retain(|r| *r != user_apps_root);
                }
            }
            ManagedLauncherPhase::Restored => {}
        }
    }

    let identity = launcher_resolution::resolve_application_identity_from_roots_with_override(
        home,
        &effective_roots,
        id.as_str(),
        path_env,
        stamp_override
            .as_ref()
            .map(|(p, s)| (p.as_path(), s.clone())),
    )?;

    let launch_meta = if let Some(ref desktop_path) = identity.xdg_identity.desktop_file {
        read_desktop_launch_metadata(Path::new(desktop_path))?
    } else if let Some(ref exe) = identity.real_executable {
        DesktopLaunchMetadata {
            raw_exec_tokens: vec![exe.clone()],
            icon: None,
            app_name: None,
            working_directory: None,
            desktop_file: None,
        }
    } else {
        return Err(ProviderError::InvalidField(
            "application_executable_unavailable",
        ));
    };

    Ok(OriginalDesktopResolution {
        identity,
        launch_meta,
        _overlay_guard: overlay_guard,
        effective_roots,
    })
}
