use crate::{
    paths::AppPaths,
    providers::{
        adapters::applications::{discover_application_for_paths, discover_from_directories},
        dto::{
            ApplicationEnvOverrideEntry, ApplicationEnvPolicySummary, ApplicationMutation,
            AssembleLaunchEnvironmentInput, ConflictCategory, ConflictDisposition, ConflictSource,
            DiscoveredApplication, LaunchEnvironmentConflict, LaunchEnvironmentReport,
            SetApplicationEnvOverrideInput,
        },
        errors::ProviderError,
        models::{
            ApplicationId, AssembledLaunchEnvironment, EnvOperation, EnvOperationKind, EnvVarName,
            PROXY_ADAPTER_VARS, ProxyOverlayScheme, ProxyOverlaySpec, ResolvedAppEnvOverride,
            validate_env_value,
        },
        repositories::SqliteProfiles,
    },
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

const PROXY_VALUE_FLAGS: &[&str] = &["--proxy-server", "--proxy-pac-url", "--proxy-bypass-list"];
const PROXY_SWITCH_FLAGS: &[&str] = &["--no-proxy-server", "--proxy-auto-detect"];
const QUIC_FLAGS: &[&str] = &["--enable-quic", "--disable-quic"];

enum OverrideEntryRef<'a> {
    Resolved(&'a ResolvedAppEnvOverride),
    Metadata(&'a crate::providers::models::SavedAppEnvOverride),
}

impl<'a> OverrideEntryRef<'a> {
    fn variable(&self) -> &EnvVarName {
        match self {
            Self::Resolved(item) => &item.variable,
            Self::Metadata(item) => &item.variable,
        }
    }

    fn kind(&self) -> EnvOperationKind {
        match self {
            Self::Resolved(item) => match item.operation {
                EnvOperation::Inherit => EnvOperationKind::Inherit,
                EnvOperation::Set(_) => EnvOperationKind::Set,
                EnvOperation::Unset => EnvOperationKind::Unset,
            },
            Self::Metadata(item) => item.operation,
        }
    }

    fn has_value(&self) -> bool {
        match self {
            Self::Resolved(item) => matches!(item.operation, EnvOperation::Set(_)),
            Self::Metadata(item) => item.has_value,
        }
    }

    fn resolved_value(&self) -> Option<&str> {
        match self {
            Self::Resolved(item) => match &item.operation {
                EnvOperation::Set(val) => Some(val.as_str()),
                _ => None,
            },
            Self::Metadata(_) => None,
        }
    }
}

pub fn initialize_application_environment(
    paths: &AppPaths,
    consent: bool,
) -> Result<u32, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    SqliteProfiles::open_existing_writable(paths.data_dir())?.initialize_application_environment()
}

pub fn list_application_env_overrides(
    paths: &AppPaths,
    app_id: &str,
) -> Result<ApplicationEnvPolicySummary, ProviderError> {
    let id = ApplicationId::parse(app_id)?;
    let store = SqliteProfiles::open_existing(paths.data_dir())?;
    if !store.applications_enabled()? {
        return Err(ProviderError::Schema);
    }
    let (revision, initialized, saved) = store.list_application_env_overrides(&id)?;
    let overrides = saved
        .into_iter()
        .map(|item| ApplicationEnvOverrideEntry {
            variable: item.variable.as_str().to_owned(),
            operation: item.operation,
            has_value: item.has_value,
        })
        .collect();
    Ok(ApplicationEnvPolicySummary {
        schema_version: 1,
        application_id: id.as_str().to_owned(),
        application_revision: revision,
        initialized,
        overrides,
    })
}

pub fn set_application_env_override(
    paths: &AppPaths,
    input: SetApplicationEnvOverrideInput,
    consent: bool,
) -> Result<ApplicationMutation, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let id = ApplicationId::parse(&input.application_id)?;
    let variable = EnvVarName::parse(&input.variable)?;
    if variable.is_proxy_adapter_var() {
        return Err(ProviderError::InvalidField("proxy_managed_variable"));
    }
    let operation = match (input.operation, input.value) {
        (EnvOperationKind::Set, Some(value)) => {
            validate_env_value(&value)?;
            EnvOperation::Set(value)
        }
        (EnvOperationKind::Set, None) => return Err(ProviderError::InvalidField("env_var_value")),
        (EnvOperationKind::Inherit, None) => EnvOperation::Inherit,
        (EnvOperationKind::Unset, None) => EnvOperation::Unset,
        (EnvOperationKind::Inherit | EnvOperationKind::Unset, Some(_)) => {
            return Err(ProviderError::InvalidField("env_var_value"));
        }
    };
    let updated_revision = SqliteProfiles::open_existing_writable(paths.data_dir())?
        .set_application_env_override(&id, input.revision, &variable, &operation)?;
    Ok(ApplicationMutation {
        id: id.as_str().to_owned(),
        revision: updated_revision,
        state: "saved",
        managed_launcher: false,
    })
}

pub fn remove_application_env_override(
    paths: &AppPaths,
    app_id: &str,
    revision: u64,
    variable: &str,
    consent: bool,
) -> Result<ApplicationMutation, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let id = ApplicationId::parse(app_id)?;
    let variable = EnvVarName::parse(variable)?;
    let updated_revision = SqliteProfiles::open_existing_writable(paths.data_dir())?
        .remove_application_env_override(&id, revision, &variable)?;
    Ok(ApplicationMutation {
        id: id.as_str().to_owned(),
        revision: updated_revision,
        state: "removed",
        managed_launcher: false,
    })
}

fn open_store_if_present(paths: &AppPaths) -> Result<Option<SqliteProfiles>, ProviderError> {
    use std::io::ErrorKind;
    match std::fs::symlink_metadata(paths.data_dir()) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ProviderError::Storage),
        Ok(m) if !m.is_dir() => return Err(ProviderError::Storage),
        Ok(_) => {}
    }
    match std::fs::symlink_metadata(paths.data_dir().join("profiles")) {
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

pub fn inspect_application_environment(
    paths: &AppPaths,
    app_id: &str,
    session_env: &BTreeMap<String, String>,
) -> Result<LaunchEnvironmentReport, ProviderError> {
    let id = ApplicationId::parse(app_id)?;
    let discovered = discover_application_for_paths(paths, id.as_str())?;
    let (revision, initialized, saved) = match open_store_if_present(paths)? {
        Some(store) if store.applications_enabled()? => {
            match store.list_application_env_overrides(&id) {
                Ok((rev, init, list)) => (Some(rev), init, list),
                Err(ProviderError::NotFound) => {
                    (None, store.application_environment_enabled()?, Vec::new())
                }
                Err(error) => return Err(error),
            }
        }
        Some(_) | None => (None, false, Vec::new()),
    };
    let refs: Vec<OverrideEntryRef<'_>> = saved.iter().map(OverrideEntryRef::Metadata).collect();
    let (_, report) =
        evaluate_launch_environment(&discovered, revision, initialized, &refs, None, session_env)?;
    Ok(report)
}

pub fn assemble_launch_environment(
    paths: &AppPaths,
    input: AssembleLaunchEnvironmentInput,
    session_env: &BTreeMap<String, String>,
) -> Result<(AssembledLaunchEnvironment, LaunchEnvironmentReport), ProviderError> {
    assemble_launch_environment_with_argv(paths, input, session_env, None, None)
}

pub(crate) fn assemble_launch_environment_with_argv(
    paths: &AppPaths,
    input: AssembleLaunchEnvironmentInput,
    session_env: &BTreeMap<String, String>,
    override_argv: Option<Vec<String>>,
    override_roots: Option<&[PathBuf]>,
) -> Result<(AssembledLaunchEnvironment, LaunchEnvironmentReport), ProviderError> {
    if let Some(overlay) = &input.proxy_overlay {
        overlay.validate()?;
    }
    let id = ApplicationId::parse(&input.application_id)?;
    let mut discovered = match override_roots {
        Some(roots) => {
            let home = paths
                .bin_dir()
                .parent()
                .and_then(Path::parent)
                .ok_or(ProviderError::InvalidField("home"))?;
            discover_from_directories(home, roots)?
                .into_iter()
                .find(|app| app.id == id.as_str())
                .ok_or(ProviderError::NotFound)?
        }
        None => discover_application_for_paths(paths, id.as_str())?,
    };
    if let Some(argv) = override_argv {
        discovered.argv = argv;
    }
    let (revision, initialized, resolved) = match open_store_if_present(paths)? {
        Some(store) if store.applications_enabled()? => {
            match store.resolve_application_env_overrides(&id) {
                Ok((rev, init, list)) => (Some(rev), init, list),
                Err(ProviderError::NotFound) => {
                    (None, store.application_environment_enabled()?, Vec::new())
                }
                Err(error) => return Err(error),
            }
        }
        Some(_) | None => (None, false, Vec::new()),
    };
    let refs: Vec<OverrideEntryRef<'_>> = resolved.iter().map(OverrideEntryRef::Resolved).collect();
    evaluate_launch_environment(
        &discovered,
        revision,
        initialized,
        &refs,
        input.proxy_overlay.as_ref(),
        session_env,
    )
}

fn is_proxy_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    PROXY_ADAPTER_VARS.contains(&upper.as_str())
}

struct DesktopPrefix<'a> {
    env: Vec<(EnvVarName, String)>,
    program: &'a str,
    args: &'a [String],
}

fn split_desktop_env_prefix(argv: &[String]) -> Result<DesktopPrefix<'_>, ProviderError> {
    if argv.is_empty() {
        return Err(ProviderError::InvalidField(
            "application_executable_unavailable",
        ));
    }
    if Path::new(&argv[0])
        .file_name()
        .is_some_and(|name| name == "env")
    {
        let mut idx = 1;
        if idx < argv.len() && argv[idx] == "--" {
            idx += 1;
        }
        let mut desktop_env = Vec::new();
        while idx < argv.len() {
            let token = &argv[idx];
            if let Some((name, val)) = token.split_once('=') {
                if name.is_empty() {
                    return Err(ProviderError::InvalidField("desktop_env_prefix"));
                }
                let var = EnvVarName::parse(name)
                    .map_err(|_| ProviderError::InvalidField("desktop_env_prefix"))?;
                validate_env_value(val)?;
                desktop_env.push((var, val.to_owned()));
                idx += 1;
            } else {
                break;
            }
        }
        if idx < argv.len() && argv[idx] == "--" {
            idx += 1;
        }
        if idx >= argv.len() || argv[idx].is_empty() || argv[idx].starts_with('-') {
            return Err(ProviderError::InvalidField("desktop_env_prefix"));
        }
        return Ok(DesktopPrefix {
            env: desktop_env,
            program: &argv[idx],
            args: &argv[idx + 1..],
        });
    }
    Ok(DesktopPrefix {
        env: Vec::new(),
        program: &argv[0],
        args: &argv[1..],
    })
}

fn record_env_conflict(
    conflicts: &mut Vec<LaunchEnvironmentConflict>,
    key: &str,
    source: ConflictSource,
) {
    if is_proxy_env_key(key) {
        conflicts.push(LaunchEnvironmentConflict {
            name: key.to_owned(),
            category: ConflictCategory::ProxyEnvironment,
            source,
            disposition: ConflictDisposition::InheritedUnchanged,
            reason_code: "PROXY_ENV_CONFLICT",
        });
    } else if EnvVarName::parse(key).is_ok_and(|v| v.is_watched_runtime_var()) {
        conflicts.push(LaunchEnvironmentConflict {
            name: key.to_owned(),
            category: ConflictCategory::RuntimeOverride,
            source,
            disposition: ConflictDisposition::InheritedUnchanged,
            reason_code: "RUNTIME_ENV_OVERRIDE",
        });
    }
}

fn evaluate_launch_environment(
    discovered: &DiscoveredApplication,
    application_revision: Option<u64>,
    env_policy_initialized: bool,
    overrides: &[OverrideEntryRef<'_>],
    proxy_overlay: Option<&ProxyOverlaySpec>,
    session_env: &BTreeMap<String, String>,
) -> Result<(AssembledLaunchEnvironment, LaunchEnvironmentReport), ProviderError> {
    let DesktopPrefix {
        env: desktop_env,
        program: raw_program,
        args: raw_args,
    } = split_desktop_env_prefix(&discovered.argv)?;
    let resolved_executable = discovered
        .executable
        .as_ref()
        .ok_or(ProviderError::InvalidField(
            "application_executable_unavailable",
        ))?;
    let program = if Path::new(raw_program).is_absolute() {
        raw_program.to_owned()
    } else {
        resolved_executable.clone()
    };

    let mut env = session_env.clone();
    let mut conflicts = Vec::new();
    for key in session_env.keys() {
        record_env_conflict(&mut conflicts, key, ConflictSource::InheritedSession);
    }

    for (var, val) in desktop_env {
        record_env_conflict(
            &mut conflicts,
            var.as_str(),
            ConflictSource::DesktopEnvPrefix,
        );
        env.insert(var.as_str().to_owned(), val);
    }

    let mut applied_overrides = Vec::with_capacity(overrides.len());
    for entry in overrides {
        let var = entry.variable();
        let kind = entry.kind();
        let has_value = entry.has_value();
        match kind {
            EnvOperationKind::Inherit => {}
            EnvOperationKind::Unset => {
                env.remove(var.as_str());
            }
            EnvOperationKind::Set => {
                if let Some(val) = entry.resolved_value() {
                    env.insert(var.as_str().to_owned(), val.to_owned());
                }
            }
        }
        applied_overrides.push(ApplicationEnvOverrideEntry {
            variable: var.as_str().to_owned(),
            operation: kind,
            has_value,
        });
        for conflict in &mut conflicts {
            if conflict.category == ConflictCategory::RuntimeOverride
                && conflict.name == var.as_str()
            {
                match kind {
                    EnvOperationKind::Inherit => {}
                    EnvOperationKind::Set => {
                        conflict.disposition = ConflictDisposition::OverriddenByAppPolicy;
                        conflict.reason_code = "APP_POLICY_OVERRIDE_SET";
                    }
                    EnvOperationKind::Unset => {
                        conflict.disposition = ConflictDisposition::UnsetByAppPolicy;
                        conflict.reason_code = "APP_POLICY_OVERRIDE_UNSET";
                    }
                }
            }
        }
    }

    let (proxy_adapter_applied, proxy_scheme) = if let Some(overlay) = proxy_overlay {
        let keys_to_strip: Vec<String> = env
            .keys()
            .filter(|k| is_proxy_env_key(k))
            .cloned()
            .collect();
        for k in keys_to_strip {
            env.remove(&k);
        }
        let (disp, code) = match overlay.scheme {
            ProxyOverlayScheme::Http | ProxyOverlayScheme::Socks5h => (
                ConflictDisposition::ManagedByProxyAdapter,
                "PROXY_ADAPTER_OVERRIDE",
            ),
            ProxyOverlayScheme::Direct => (
                ConflictDisposition::StrippedForExplicitDirect,
                "PROXY_STRIPPED_EXPLICIT_DIRECT",
            ),
        };
        for conflict in &mut conflicts {
            if conflict.category == ConflictCategory::ProxyEnvironment {
                conflict.disposition = disp;
                conflict.reason_code = code;
            }
        }
        if matches!(
            overlay.scheme,
            ProxyOverlayScheme::Http | ProxyOverlayScheme::Socks5h
        ) {
            let port = overlay
                .loopback_port
                .ok_or(ProviderError::InvalidField("proxy_overlay"))?;
            let endpoint = format!("{}://127.0.0.1:{port}", overlay.scheme.as_str());
            for key in [
                "ALL_PROXY",
                "all_proxy",
                "HTTP_PROXY",
                "http_proxy",
                "HTTPS_PROXY",
                "https_proxy",
            ] {
                env.insert(key.to_owned(), endpoint.clone());
            }
            if let Some(no_proxy) = &overlay.no_proxy {
                env.insert("NO_PROXY".to_owned(), no_proxy.clone());
                env.insert("no_proxy".to_owned(), no_proxy.clone());
            }
        }
        (true, Some(overlay.scheme.as_str()))
    } else {
        (false, None)
    };

    let strip_chromium_flags = proxy_overlay.is_some_and(|o| o.apply_chromium_flags);
    let managing_proxy_quic = proxy_overlay.is_some_and(|o| {
        o.apply_chromium_flags
            && matches!(
                o.scheme,
                ProxyOverlayScheme::Http | ProxyOverlayScheme::Socks5h
            )
    });
    let (flag_disp, flag_code) = match proxy_overlay {
        Some(o) if o.apply_chromium_flags => match o.scheme {
            ProxyOverlayScheme::Http | ProxyOverlayScheme::Socks5h => (
                ConflictDisposition::ManagedByProxyAdapter,
                "CHROMIUM_PROXY_FLAG_OVERRIDE",
            ),
            ProxyOverlayScheme::Direct => (
                ConflictDisposition::StrippedForExplicitDirect,
                "CHROMIUM_PROXY_FLAG_STRIPPED_DIRECT",
            ),
        },
        _ => (
            ConflictDisposition::InheritedUnchanged,
            "CHROMIUM_PROXY_FLAG",
        ),
    };

    let mut cleaned_args = Vec::with_capacity(raw_args.len());
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            cleaned_args.extend(raw_args[i..].iter().cloned());
            break;
        }
        if PROXY_VALUE_FLAGS.contains(&arg.as_str()) {
            if i + 1 >= raw_args.len() || raw_args[i + 1].starts_with("--") {
                return Err(ProviderError::InvalidField("chromium_proxy_flag"));
            }
            conflicts.push(LaunchEnvironmentConflict {
                name: arg.clone(),
                category: ConflictCategory::ChromiumProxyFlag,
                source: ConflictSource::DesktopArgv,
                disposition: flag_disp,
                reason_code: flag_code,
            });
            if !strip_chromium_flags {
                cleaned_args.push(arg.clone());
                cleaned_args.push(raw_args[i + 1].clone());
            }
            i += 2;
            continue;
        }
        if let Some(flag) = PROXY_VALUE_FLAGS
            .iter()
            .find(|f| arg.len() > f.len() && arg.starts_with(*f) && arg.as_bytes()[f.len()] == b'=')
        {
            conflicts.push(LaunchEnvironmentConflict {
                name: (*flag).to_owned(),
                category: ConflictCategory::ChromiumProxyFlag,
                source: ConflictSource::DesktopArgv,
                disposition: flag_disp,
                reason_code: flag_code,
            });
            if !strip_chromium_flags {
                cleaned_args.push(arg.clone());
            }
            i += 1;
            continue;
        }
        if PROXY_SWITCH_FLAGS.contains(&arg.as_str()) {
            conflicts.push(LaunchEnvironmentConflict {
                name: arg.clone(),
                category: ConflictCategory::ChromiumProxyFlag,
                source: ConflictSource::DesktopArgv,
                disposition: flag_disp,
                reason_code: flag_code,
            });
            if !strip_chromium_flags {
                cleaned_args.push(arg.clone());
            }
            i += 1;
            continue;
        }
        if QUIC_FLAGS.contains(&arg.as_str()) && managing_proxy_quic {
            conflicts.push(LaunchEnvironmentConflict {
                name: arg.clone(),
                category: ConflictCategory::ChromiumProxyFlag,
                source: ConflictSource::DesktopArgv,
                disposition: flag_disp,
                reason_code: flag_code,
            });
            i += 1;
            continue;
        }
        cleaned_args.push(arg.clone());
        i += 1;
    }

    let mut prefix_args = Vec::new();
    let mut chromium_flags_applied = false;
    let mut quic_disabled = false;
    if let Some(overlay) = proxy_overlay
        && overlay.apply_chromium_flags
    {
        match overlay.scheme {
            ProxyOverlayScheme::Http | ProxyOverlayScheme::Socks5h => {
                let port = overlay
                    .loopback_port
                    .ok_or(ProviderError::InvalidField("proxy_overlay"))?;
                let chromium_scheme = match overlay.scheme {
                    ProxyOverlayScheme::Socks5h => "socks5",
                    ProxyOverlayScheme::Http => "http",
                    ProxyOverlayScheme::Direct => unreachable!(),
                };
                prefix_args.push(format!(
                    "--proxy-server={chromium_scheme}://127.0.0.1:{port}"
                ));
                if let Some(no_proxy) = &overlay.no_proxy {
                    prefix_args.push(format!("--proxy-bypass-list={no_proxy}"));
                }
                if overlay.disable_quic {
                    prefix_args.push("--disable-quic".to_owned());
                    quic_disabled = true;
                }
                chromium_flags_applied = true;
            }
            ProxyOverlayScheme::Direct => {
                if overlay.explicit_direct_flag {
                    prefix_args.push("--no-proxy-server".to_owned());
                    chromium_flags_applied = true;
                }
            }
        }
    }
    prefix_args.extend(cleaned_args);

    let assembled = AssembledLaunchEnvironment {
        program,
        args: prefix_args,
        env,
    };
    let report = LaunchEnvironmentReport {
        schema_version: 1,
        application_id: discovered.id.clone(),
        application_revision,
        runtime: discovered.runtime.runtime,
        runtime_confidence: discovered.runtime.confidence,
        env_policy_initialized,
        conflicts,
        applied_overrides,
        proxy_adapter_applied,
        proxy_scheme,
        chromium_flags_applied,
        quic_disabled,
        execution_authorized: false,
        global_environment_mutated: false,
    };
    Ok((assembled, report))
}
