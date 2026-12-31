use crate::{
    paths::AppPaths,
    providers::{
        adapters::applications::{
            application_processes, discover_applications, discover_applications_fast,
        },
        contracts::ProfileRepository,
        dto::{
            ApplicationGroupInfo, ApplicationInventory, ApplicationItem, ApplicationMutation,
            ApplicationPolicyInfo, ApplicationProfileInfo, ApplicationRouteCapabilities,
            DiscoveredApplication, EffectiveApplicationPolicy, RuntimeDetection,
        },
        errors::ProviderError,
        models::{ApplicationGroupId, ApplicationId, ApplicationMode, ApplicationPolicy, Profile},
        repositories::SqliteProfiles,
    },
};
use std::{collections::HashMap, path::Path};

fn info_policy(policy: &ApplicationPolicy) -> ApplicationPolicyInfo {
    ApplicationPolicyInfo {
        profile_id: policy.profile_id.as_ref().map(|p| p.as_str().to_owned()),
        profile_revision: policy.profile_revision,
        mode: policy.mode,
        compatibility: policy.compatibility,
    }
}
fn profile_info(profile: Profile) -> ApplicationProfileInfo {
    let (supported, reason) = if profile.spec.engine == crate::providers::models::EngineId::Native
        && matches!(
            profile.spec.protocol,
            crate::providers::models::Protocol::Socks5
                | crate::providers::models::Protocol::Http
                | crate::providers::models::Protocol::Https
        ) {
        (
            false,
            Some("Native application launch is not implemented; policy metadata only.".into()),
        )
    } else {
        (
            false,
            Some("This provider has no verified application-proxy listener adapter yet.".into()),
        )
    };
    ApplicationProfileInfo {
        id: profile.id.as_str().into(),
        revision: profile.revision,
        label: profile.spec.label,
        engine: profile.spec.engine.as_str().into(),
        protocol: format!("{:?}", profile.spec.protocol).to_ascii_lowercase(),
        has_credential: profile.has_credential,
        app_proxy_supported: supported,
        unsupported_reason: reason,
    }
}
fn validate_policy(data: &Path, policy: &ApplicationPolicy) -> Result<(), ProviderError> {
    if policy.mode == ApplicationMode::NetworkProxy || policy.mode == ApplicationMode::WholeDevice {
        return Err(ProviderError::UnsupportedOperation);
    }
    match &policy.profile_id {
        None if policy.mode == ApplicationMode::Direct => Ok(()),
        Some(id) => {
            let store = SqliteProfiles::open_existing(data)?;
            let profile = store.get(id)?;
            if Some(profile.revision) != policy.profile_revision {
                return Err(ProviderError::Conflict);
            }

            Ok(())
        }
        _ => Err(ProviderError::InvalidField("application_policy")),
    }
}
fn discovered_by_id<'a>(
    apps: &'a [DiscoveredApplication],
    id: &ApplicationId,
) -> Option<&'a DiscoveredApplication> {
    apps.iter().find(|a| a.id == id.as_str())
}
pub fn initialize_applications(paths: &AppPaths, consent: bool) -> Result<u32, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    SqliteProfiles::open_existing_writable(paths.data_dir())?.initialize_applications()
}
pub fn list_applications(paths: &AppPaths) -> Result<ApplicationInventory, ProviderError> {
    list_applications_inner(paths, true)
}
/// Fast UI listing that omits 32 MiB ELF runtime scanning.
pub fn list_applications_fast(paths: &AppPaths) -> Result<ApplicationInventory, ProviderError> {
    list_applications_inner(paths, false)
}
fn list_applications_inner(
    paths: &AppPaths,
    scan_runtime: bool,
) -> Result<ApplicationInventory, ProviderError> {
    let discovered = if scan_runtime {
        discover_applications()?
    } else {
        discover_applications_fast()?
    };
    let mut saved = HashMap::new();
    let mut groups = HashMap::new();
    let mut group_policies = HashMap::new();
    let mut profiles = Vec::new();
    let initialized = match SqliteProfiles::open_existing(paths.data_dir()) {
        Ok(store) => {
            profiles = store
                .list(50, None)?
                .into_iter()
                .map(profile_info)
                .collect();
            if store.applications_enabled()? {
                for app in store.list_saved_applications()? {
                    saved.insert(app.id.clone(), app);
                }
                let mut after = None;
                loop {
                    let page = store.list_application_groups(50, after.as_ref())?;
                    if page.is_empty() {
                        break;
                    }
                    after = page.last().map(|g| g.id.clone());
                    for group in page {
                        let count = saved
                            .values()
                            .filter(|app| app.group_id.as_ref() == Some(&group.id))
                            .count();
                        groups.insert(
                            group.id.clone(),
                            ApplicationGroupInfo {
                                id: group.id.as_str().into(),
                                revision: group.revision,
                                label: group.label,
                                members: count,
                                policy: None,
                            },
                        );
                    }
                }
                for policy in store.list_application_group_policies()? {
                    group_policies.insert(policy.group_id.clone(), policy.policy);
                }
                true
            } else {
                false
            }
        }
        Err(ProviderError::NotFound) => false,
        Err(error) => return Err(error),
    };
    for (group, policy) in &group_policies {
        if let Some(item) = groups.get_mut(group) {
            item.policy = Some(info_policy(policy));
        }
    }
    let mut apps = discovered;
    let mut known = apps
        .iter()
        .map(|a| a.id.clone())
        .collect::<std::collections::HashSet<_>>();
    for saved_app in saved.values() {
        if !known.contains(saved_app.id.as_str()) {
            apps.push(DiscoveredApplication {
                id: saved_app.id.as_str().into(),
                label: saved_app
                    .label_override
                    .clone()
                    .unwrap_or_else(|| saved_app.id.as_str().into()),
                description: String::new(),
                icon: "application-x-executable".into(),
                source: "missing".into(),
                desktop_file: None,
                executable: None,
                argv: Vec::new(),
                runtime: RuntimeDetection {
                    runtime: crate::providers::models::ApplicationRuntime::Unknown,
                    confidence: crate::providers::models::RuntimeConfidence::Unknown,
                    evidence: Vec::new(),
                    warnings: vec!["Application launcher is no longer discoverable.".into()],
                    strategy: "manual",
                },
                running_processes: Vec::new(),
            });
            known.insert(saved_app.id.as_str().into());
        }
    }
    let mut items = Vec::with_capacity(apps.len());
    for mut app in apps {
        if let Some(exe) = app.executable.as_deref() {
            app.running_processes = application_processes(exe);
        }
        let id = ApplicationId::parse(&app.id)?;
        let saved_app = saved.get(&id);
        let group_id = saved_app.and_then(|a| a.group_id.as_ref());
        let group_label = group_id.and_then(|g| groups.get(g).map(|v| v.label.clone()));
        let group_policy = group_id.and_then(|g| group_policies.get(g));
        let effective = group_policy
            .map(|p| EffectiveApplicationPolicy {
                source: "group".into(),
                profile_id: p.profile_id.as_ref().map(|v| v.as_str().into()),
                profile_revision: p.profile_revision,
                mode: p.mode,
                compatibility: p.compatibility,
            })
            .or_else(|| {
                saved_app
                    .and_then(|a| a.policy.as_ref())
                    .map(|p| EffectiveApplicationPolicy {
                        source: "application".into(),
                        profile_id: p.profile_id.as_ref().map(|v| v.as_str().into()),
                        profile_revision: p.profile_revision,
                        mode: p.mode,
                        compatibility: p.compatibility,
                    })
            });
        items.push(ApplicationItem {
            route_capabilities: ApplicationRouteCapabilities::unavailable(app.runtime.runtime),
            application: app,
            saved: saved_app.is_some(),
            revision: saved_app.map(|a| a.revision),
            label_override: saved_app.and_then(|a| a.label_override.clone()),
            group_id: group_id.map(|v| v.as_str().into()),
            group_label,
            individual_policy: saved_app.and_then(|a| a.policy.as_ref()).map(info_policy),
            effective_policy: effective,
            managed_launcher: false,
        });
    }
    items.sort_by(|a, b| {
        b.saved.cmp(&a.saved).then_with(|| {
            a.application
                .label
                .to_lowercase()
                .cmp(&b.application.label.to_lowercase())
                .then(a.application.id.cmp(&b.application.id))
        })
    });
    let truncated = items.len() > MAX_APPLICATIONS_FOR_UI;
    items.truncate(MAX_APPLICATIONS_FOR_UI);
    let mut groups: Vec<_> = groups.into_values().collect();
    groups.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(ApplicationInventory {
        schema_version: 1,
        initialized,
        applications: items,
        groups,
        profiles,
        truncated,
    })
}
const MAX_APPLICATIONS_FOR_UI: usize = 512;
pub fn add_application(
    paths: &AppPaths,
    id: &str,
    consent: bool,
) -> Result<ApplicationMutation, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let id = ApplicationId::parse(id)?;
    let apps = discover_applications_fast()?;
    let app = discovered_by_id(&apps, &id).ok_or(ProviderError::NotFound)?;
    let saved = SqliteProfiles::open_existing_writable(paths.data_dir())?.add_application(
        &id,
        &app.source,
        app.desktop_file.as_deref(),
        app.executable.as_deref(),
    )?;
    Ok(ApplicationMutation {
        id: id.as_str().into(),
        revision: saved.revision,
        state: "saved",
        managed_launcher: false,
    })
}
pub fn create_application_group(
    paths: &AppPaths,
    label: &str,
    consent: bool,
) -> Result<ApplicationGroupInfo, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let group = SqliteProfiles::open_existing_writable(paths.data_dir())?
        .create_application_group(label)?;
    Ok(ApplicationGroupInfo {
        id: group.id.as_str().into(),
        revision: group.revision,
        label: group.label,
        members: 0,
        policy: None,
    })
}
pub fn rename_application_group(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    label: &str,
    consent: bool,
) -> Result<ApplicationGroupInfo, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let group = SqliteProfiles::open_existing_writable(paths.data_dir())?
        .rename_application_group(&ApplicationGroupId::parse(id)?, revision, label)?;
    Ok(ApplicationGroupInfo {
        id: group.id.as_str().into(),
        revision: group.revision,
        label: group.label,
        members: 0,
        policy: None,
    })
}
fn receipt(id: &ApplicationId, revision: u64, state: &'static str) -> ApplicationMutation {
    ApplicationMutation {
        id: id.as_str().into(),
        revision,
        state,
        managed_launcher: false,
    }
}
pub fn assign_application_group(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    group: Option<&str>,
    consent: bool,
) -> Result<ApplicationMutation, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let id = ApplicationId::parse(id)?;
    let group = group.map(ApplicationGroupId::parse).transpose()?;
    let app = SqliteProfiles::open_existing_writable(paths.data_dir())?.assign_application_group(
        &id,
        revision,
        group.as_ref(),
    )?;
    Ok(receipt(&id, app.revision, "updated"))
}
pub fn set_application_policy(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    policy: ApplicationPolicy,
    consent: bool,
) -> Result<ApplicationMutation, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    validate_policy(paths.data_dir(), &policy)?;
    let id = ApplicationId::parse(id)?;
    let app = SqliteProfiles::open_existing_writable(paths.data_dir())?
        .set_application_policy(&id, revision, &policy)?;
    Ok(receipt(&id, app.revision, "saved"))
}
pub fn clear_application_policy(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    consent: bool,
) -> Result<ApplicationMutation, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let id = ApplicationId::parse(id)?;
    let app = SqliteProfiles::open_existing_writable(paths.data_dir())?
        .clear_application_policy(&id, revision)?;
    Ok(receipt(&id, app.revision, "cleared"))
}
pub fn set_application_group_policy(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    policy: ApplicationPolicy,
    consent: bool,
) -> Result<ApplicationMutation, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    validate_policy(paths.data_dir(), &policy)?;
    let group = ApplicationGroupId::parse(id)?;
    let result = SqliteProfiles::open_existing_writable(paths.data_dir())?
        .set_application_group_policy(&group, revision, &policy)?;
    Ok(ApplicationMutation {
        id: id.into(),
        revision: result.revision,
        state: "saved",
        managed_launcher: false,
    })
}
pub fn clear_application_group_policy(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    consent: bool,
) -> Result<ApplicationMutation, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let group = ApplicationGroupId::parse(id)?;
    SqliteProfiles::open_existing_writable(paths.data_dir())?
        .clear_application_group_policy(&group, revision)?;
    Ok(ApplicationMutation {
        id: id.into(),
        revision: revision + 1,
        state: "cleared",
        managed_launcher: false,
    })
}
pub fn rename_application(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    label: &str,
    consent: bool,
) -> Result<ApplicationMutation, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let id = ApplicationId::parse(id)?;
    let app = SqliteProfiles::open_existing_writable(paths.data_dir())?
        .rename_application(&id, revision, label)?;
    Ok(receipt(&id, app.revision, "renamed"))
}
pub fn remove_application(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    consent: bool,
) -> Result<ApplicationMutation, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let id = ApplicationId::parse(id)?;
    SqliteProfiles::open_existing_writable(paths.data_dir())?.remove_application(&id, revision)?;
    Ok(receipt(&id, revision, "removed"))
}
pub fn delete_application_group(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    consent: bool,
) -> Result<ApplicationMutation, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let group = ApplicationGroupId::parse(id)?;
    SqliteProfiles::open_existing_writable(paths.data_dir())?
        .delete_application_group(&group, revision)?;
    Ok(ApplicationMutation {
        id: id.into(),
        revision,
        state: "deleted",
        managed_launcher: false,
    })
}
pub fn plan_application_launch(
    paths: &AppPaths,
    id: &str,
) -> Result<crate::providers::dto::ApplicationLaunchPlan, ProviderError> {
    let id = ApplicationId::parse(id)?;
    let inv = list_applications(paths)?;
    let app = inv
        .applications
        .into_iter()
        .find(|a| a.application.id == id.as_str())
        .ok_or(ProviderError::NotFound)?;
    let reason = match app.effective_policy.as_ref() {
        _ if app.application.executable.is_none() => "APPLICATION_EXECUTABLE_UNAVAILABLE",
        None => "EXPLICIT_POLICY_REQUIRED",
        Some(p) if p.mode == ApplicationMode::Direct => "EXPLICIT_DIRECT_EXECUTION_NOT_IMPLEMENTED",
        Some(p) => {
            let store = SqliteProfiles::open_existing(paths.data_dir())?;
            let profile_id = crate::providers::models::ProfileId::parse(
                p.profile_id.as_deref().ok_or(ProviderError::Storage)?,
            )?;
            let profile = store.get(&profile_id)?;
            if Some(profile.revision) != p.profile_revision {
                "STALE_PROFILE_REVISION"
            } else {
                "APPLICATION_LAUNCH_ADAPTER_UNAVAILABLE"
            }
        }
    };
    Ok(crate::providers::dto::ApplicationLaunchPlan {
        route_capabilities: app.route_capabilities,
        application_id: id.as_str().into(),
        policy: app.effective_policy,
        state: "blocked",
        reason,
        alternatives: inv.profiles,
        execution_authorized: false,
        direct_fallback: false,
    })
}
