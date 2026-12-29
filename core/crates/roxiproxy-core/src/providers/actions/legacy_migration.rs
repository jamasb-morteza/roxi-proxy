use crate::{
    paths::AppPaths,
    providers::{
        adapters::{create_private, secure_directory, sync_dir},
        dto::{
            LEGACY_MIGRATION_SCHEMA_VERSION, LegacyMigrationPreviewDto, LegacyMigrationReceiptDto,
            MAX_LEGACY_STATE_BYTES,
        },
        errors::ProviderError,
        models::{LegacyMigrationPlan, RouteRuleSettings, WholeDevicePolicy, is_valid_sha256_hex},
        repositories::SqliteProfiles,
    },
};
use ring::rand::{SecureRandom, SystemRandom};
use rustix::fs::{Mode, OFlags, open};
use serde::Serialize;
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

const MAX_PRE_DB_BACKUP_BYTES: u64 = 256 * 1024 * 1024;
const LEGACY_DIR_NAME: &str = "omarchy-app-proxy";
const LEGACY_STATE_FILE: &str = "state.json";

#[derive(Serialize)]
struct MigrationBackupManifest<'a> {
    schema_version: u8,
    source_sha256: &'a str,
    pre_core_db_sha256: Option<String>,
    review_token: &'a str,
    existing_schema_version: u32,
    counts: &'a crate::providers::dto::LegacyMigrationCountsDto,
}

/// Resolve the default legacy configuration directory (`$XDG_CONFIG_HOME/omarchy-app-proxy`
/// or `$HOME/.config/omarchy-app-proxy`) without touching the filesystem.
pub fn default_legacy_dir() -> Result<PathBuf, ProviderError> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        return Ok(xdg.join(LEGACY_DIR_NAME));
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or(ProviderError::Storage)?;
    Ok(home.join(".config").join(LEGACY_DIR_NAME))
}

fn read_legacy_state(legacy_dir: &Path) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    if !legacy_dir.is_absolute()
        || legacy_dir
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ProviderError::InvalidField("legacy_dir"));
    }
    let euid = rustix::process::geteuid().as_raw();
    let dir_meta = match fs::symlink_metadata(legacy_dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Err(ProviderError::NotFound),
        Err(_) => return Err(ProviderError::Storage),
    };
    if !dir_meta.is_dir() || dir_meta.uid() != euid || dir_meta.mode() & 0o022 != 0 {
        return Err(ProviderError::Storage);
    }

    let state_path = legacy_dir.join(LEGACY_STATE_FILE);
    let file_meta = match fs::symlink_metadata(&state_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Err(ProviderError::NotFound),
        Err(_) => return Err(ProviderError::Storage),
    };
    if !file_meta.is_file()
        || file_meta.uid() != euid
        || file_meta.nlink() != 1
        || file_meta.len() > MAX_LEGACY_STATE_BYTES as u64
    {
        return Err(if file_meta.len() > MAX_LEGACY_STATE_BYTES as u64 {
            ProviderError::InvalidField("legacy_state")
        } else {
            ProviderError::Storage
        });
    }

    let file = fs::File::from(
        open(
            &state_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| ProviderError::Storage)?,
    );
    let opened_meta = file.metadata().map_err(|_| ProviderError::Storage)?;
    if !opened_meta.is_file()
        || opened_meta.uid() != euid
        || opened_meta.nlink() != 1
        || opened_meta.len() > MAX_LEGACY_STATE_BYTES as u64
    {
        return Err(if opened_meta.len() > MAX_LEGACY_STATE_BYTES as u64 {
            ProviderError::InvalidField("legacy_state")
        } else {
            ProviderError::Storage
        });
    }

    let mut raw = Zeroizing::new(Vec::new());
    file.take(MAX_LEGACY_STATE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::Storage)?;
    if raw.is_empty() || raw.len() > MAX_LEGACY_STATE_BYTES {
        return Err(ProviderError::InvalidField("legacy_state"));
    }
    Ok(raw)
}

fn copy_pre_core_db_backup(
    data_dir: &Path,
    backup_dir: &Path,
) -> Result<Option<String>, ProviderError> {
    let db_path = data_dir.join("profiles").join("profiles.sqlite3");
    let euid = rustix::process::geteuid().as_raw();
    let meta = match fs::symlink_metadata(&db_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ProviderError::Storage),
    };
    if !meta.is_file()
        || meta.uid() != euid
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || meta.len() > MAX_PRE_DB_BACKUP_BYTES
    {
        return Err(ProviderError::Storage);
    }
    let mut src = fs::File::from(
        open(
            &db_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| ProviderError::Storage)?,
    );
    let mut dst = create_private(&backup_dir.join("pre-core-profiles.sqlite3"))?;
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = src.read(&mut buf).map_err(|_| ProviderError::Storage)?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or(ProviderError::Storage)?;
        if total > MAX_PRE_DB_BACKUP_BYTES {
            return Err(ProviderError::Storage);
        }
        hasher.update(&buf[..read]);
        dst.write_all(&buf[..read])
            .map_err(|_| ProviderError::Storage)?;
    }
    dst.sync_all().map_err(|_| ProviderError::Storage)?;
    Ok(Some(hex::encode(hasher.finish().as_ref())))
}

fn write_private_backup(
    paths: &AppPaths,
    raw_state: &[u8],
    plan: &LegacyMigrationPlan,
) -> Result<PathBuf, ProviderError> {
    let migrations_dir = paths.state_dir().join("migrations");
    secure_directory(&migrations_dir)?;
    let mut random = [0u8; 8];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| ProviderError::Storage)?;
    let backup_dir = migrations_dir.join(format!("backup-{}", hex::encode(random)));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&backup_dir)
        .map_err(|_| ProviderError::Storage)?;

    let mut state_file = create_private(&backup_dir.join("legacy-state.json"))?;
    state_file
        .write_all(raw_state)
        .map_err(|_| ProviderError::Storage)?;
    state_file.sync_all().map_err(|_| ProviderError::Storage)?;

    let pre_core_db_sha256 = copy_pre_core_db_backup(paths.data_dir(), &backup_dir)?;

    let manifest = MigrationBackupManifest {
        schema_version: LEGACY_MIGRATION_SCHEMA_VERSION,
        source_sha256: &plan.preview.source_sha256,
        pre_core_db_sha256,
        review_token: &plan.preview.review_token,
        existing_schema_version: plan.preview.existing_schema_version,
        counts: &plan.preview.counts,
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|_| ProviderError::Storage)?;
    let mut manifest_file = create_private(&backup_dir.join("manifest.json"))?;
    manifest_file
        .write_all(&manifest_bytes)
        .map_err(|_| ProviderError::Storage)?;
    manifest_file
        .sync_all()
        .map_err(|_| ProviderError::Storage)?;

    sync_dir(&backup_dir)?;
    sync_dir(&migrations_dir)?;
    Ok(backup_dir)
}

/// Read-only discovery, validation, and sanitized preview of legacy `state.json`.
/// Never creates directories, modifies SQLite, or writes to `legacy_dir`.
pub fn preview_legacy_migration(
    paths: &AppPaths,
    legacy_dir: &Path,
) -> Result<LegacyMigrationPreviewDto, ProviderError> {
    let raw = read_legacy_state(legacy_dir)?;
    let snapshot = SqliteProfiles::read_migration_snapshot(paths.data_dir())?;
    let plan = LegacyMigrationPlan::from_raw(&raw, &snapshot)?;
    Ok(plan.preview)
}

/// Back up legacy `state.json` (and any existing Core SQLite file) with `0o700`/`0o600`
/// permissions and atomically apply the reviewed migration plan in one transaction.
pub fn apply_legacy_migration(
    paths: &AppPaths,
    legacy_dir: &Path,
    expected_review_token: &str,
    consent: bool,
) -> Result<LegacyMigrationReceiptDto, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    if !is_valid_sha256_hex(expected_review_token) {
        return Err(ProviderError::InvalidField("review_token"));
    }
    let raw = read_legacy_state(legacy_dir)?;
    let snapshot = SqliteProfiles::read_migration_snapshot(paths.data_dir())?;
    let original_schema_version = snapshot.schema_version;
    let original_route_rules_enabled = snapshot.route_rules_enabled;
    let plan = LegacyMigrationPlan::from_raw(&raw, &snapshot)?;

    if plan.preview.review_token != expected_review_token {
        return Err(ProviderError::Conflict);
    }
    if plan.preview.counts.conflicts > 0 {
        return Err(ProviderError::Conflict);
    }
    if plan.total_creates() == 0 {
        return Ok(LegacyMigrationReceiptDto {
            schema_version: LEGACY_MIGRATION_SCHEMA_VERSION,
            source_sha256: plan.preview.source_sha256,
            review_token: plan.preview.review_token,
            backup_dir: None,
            target_schema_version: original_schema_version,
            created_profiles: 0,
            created_profile_groups: 0,
            created_app_groups: 0,
            created_apps: 0,
            updated_whole_device_policy: false,
            updated_route_rule_settings: false,
            created_route_rules: 0,
            already_migrated: plan.preview.counts.already_migrated,
            unsupported_needs_review: plan.preview.counts.unsupported_needs_review,
            warnings: plan.preview.warnings,
            legacy_untouched: true,
            runtime_ready: false,
            execution_authorized: false,
            host_network_mutated: false,
        });
    }

    let backup_dir = write_private_backup(paths, &raw, &plan)?;

    let profiles_dir = paths.data_dir().join("profiles");
    let mut repo = match fs::symlink_metadata(&profiles_dir) {
        Ok(_) => SqliteProfiles::open_existing_writable(paths.data_dir())?,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            SqliteProfiles::open(paths.data_dir())?
        }
        Err(_) => return Err(ProviderError::Storage),
    };
    let target_schema_version = repo.ensure_schema_v12()?;

    let source_sha256 = plan.preview.source_sha256.clone();
    let expected = expected_review_token.to_owned();
    let expected_schema_for_token = if original_schema_version == 0 {
        0
    } else {
        original_schema_version
    };
    let written = repo.apply_legacy_migration_atomic(&plan, |locked| {
        if original_schema_version < 11
            && locked.whole_device_policy != WholeDevicePolicy::default_disabled()
        {
            return Err(ProviderError::Conflict);
        }
        if original_schema_version < 12
            && (!locked.route_rules.is_empty()
                || locked.route_rule_settings != RouteRuleSettings::default_settings())
        {
            return Err(ProviderError::Conflict);
        }
        let actual_token = locked.review_token_for_state(
            &source_sha256,
            expected_schema_for_token,
            original_route_rules_enabled,
        )?;
        if actual_token != expected {
            return Err(ProviderError::Conflict);
        }
        Ok(())
    })?;

    Ok(LegacyMigrationReceiptDto {
        schema_version: LEGACY_MIGRATION_SCHEMA_VERSION,
        source_sha256: plan.preview.source_sha256,
        review_token: plan.preview.review_token,
        backup_dir: Some(backup_dir.to_string_lossy().into_owned()),
        target_schema_version,
        created_profiles: written.created_profiles,
        created_profile_groups: written.created_profile_groups,
        created_app_groups: written.created_app_groups,
        created_apps: written.created_apps,
        updated_whole_device_policy: written.updated_whole_device_policy,
        updated_route_rule_settings: written.updated_route_rule_settings,
        created_route_rules: written.created_route_rules,
        already_migrated: plan.preview.counts.already_migrated,
        unsupported_needs_review: plan.preview.counts.unsupported_needs_review,
        warnings: plan.preview.warnings,
        legacy_untouched: true,
        runtime_ready: false,
        execution_authorized: false,
        host_network_mutated: false,
    })
}
