use crate::{
    commands::ApplicationAdminCommand,
    dto::{ApplicationAdminResponse, ErrorResponse},
};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{
        actions,
        contracts::ProfileRepository,
        dto::{GuardedLaunchRequest, SetApplicationEnvOverrideInput},
        errors::ProviderError,
        models::{
            ApplicationCompatibility, ApplicationMode, ApplicationPolicy, EnvOperationKind,
            MAX_ENV_VALUE_BYTES, ProfileId, SingleInstanceLaunchPolicy, validate_env_value,
        },
        repositories::SqliteProfiles,
    },
};
use std::{
    collections::BTreeMap,
    io::{self, Read},
};
use zeroize::Zeroizing;

fn read_env_value_stdin() -> Result<Zeroizing<String>, ProviderError> {
    let mut raw = Zeroizing::new(Vec::new());
    io::stdin()
        .lock()
        .take(MAX_ENV_VALUE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::InvalidField("env_var_value"))?;
    if raw.len() > MAX_ENV_VALUE_BYTES {
        return Err(ProviderError::InvalidField("env_var_value"));
    }
    let text =
        std::str::from_utf8(&raw).map_err(|_| ProviderError::InvalidField("env_var_value"))?;
    let value = Zeroizing::new(text.to_owned());
    validate_env_value(&value)?;
    Ok(value)
}

fn policy(
    paths: &AppPaths,
    mode: &str,
    profile_id: Option<String>,
    profile_revision: Option<u64>,
    compatibility: &str,
) -> Result<ApplicationPolicy, ProviderError> {
    let mode = ApplicationMode::parse(mode)?;
    let compatibility = ApplicationCompatibility::parse(compatibility)?;
    match (mode, profile_id) {
        (ApplicationMode::Direct, None) if profile_revision.is_none() => Ok(ApplicationPolicy {
            profile_id: None,
            profile_revision: None,
            mode,
            compatibility,
        }),
        (ApplicationMode::Direct, _) => Err(ProviderError::InvalidField("application_policy")),
        (_, Some(id)) => {
            let id = ProfileId::parse(&id)?;
            let store = SqliteProfiles::open_existing(paths.data_dir())?;
            let profile = store.get(&id)?;
            if profile_revision != Some(profile.revision) {
                return Err(ProviderError::Conflict);
            }
            Ok(ApplicationPolicy {
                profile_id: Some(id),
                profile_revision: Some(profile.revision),
                mode,
                compatibility,
            })
        }
        _ => Err(ProviderError::InvalidField("application_profile_required")),
    }
}
pub fn run(
    paths: &AppPaths,
    command: ApplicationAdminCommand,
) -> Result<ApplicationAdminResponse, ErrorResponse> {
    use ApplicationAdminCommand::*;
    Ok(match command {
        Init { consent } => ApplicationAdminResponse::Initialized {
            schema_version: actions::initialize_applications(paths, consent)?,
        },
        List { fast } => ApplicationAdminResponse::Inventory(Box::new(if fast {
            actions::list_applications_fast(paths)?
        } else {
            actions::list_applications(paths)?
        })),
        Add { id, consent } => {
            ApplicationAdminResponse::Mutation(actions::add_application(paths, &id, consent)?)
        }
        Rename {
            id,
            revision,
            label,
            consent,
        } => ApplicationAdminResponse::Mutation(actions::rename_application(
            paths, &id, revision, &label, consent,
        )?),
        Remove {
            id,
            revision,
            consent,
        } => ApplicationAdminResponse::Mutation(actions::remove_application(
            paths, &id, revision, consent,
        )?),
        GroupCreate { label, consent } => ApplicationAdminResponse::Group(
            actions::create_application_group(paths, &label, consent)?,
        ),
        GroupRename {
            id,
            revision,
            label,
            consent,
        } => ApplicationAdminResponse::Group(actions::rename_application_group(
            paths, &id, revision, &label, consent,
        )?),
        GroupDelete {
            id,
            revision,
            consent,
        } => ApplicationAdminResponse::Mutation(actions::delete_application_group(
            paths, &id, revision, consent,
        )?),
        GroupAssign {
            id,
            revision,
            group,
            consent,
        } => ApplicationAdminResponse::Mutation(actions::assign_application_group(
            paths,
            &id,
            revision,
            group.as_deref(),
            consent,
        )?),
        SetRule {
            id,
            revision,
            mode,
            profile_id,
            profile_revision,
            compatibility,
            consent,
        } => {
            if !consent {
                return Err(ProviderError::ConsentRequired.into());
            }
            let rule = policy(paths, &mode, profile_id, profile_revision, &compatibility)?;
            ApplicationAdminResponse::Mutation(actions::set_application_policy(
                paths, &id, revision, rule, consent,
            )?)
        }
        ClearRule {
            id,
            revision,
            consent,
        } => ApplicationAdminResponse::Mutation(actions::clear_application_policy(
            paths, &id, revision, consent,
        )?),
        SetGroupRule {
            id,
            revision,
            mode,
            profile_id,
            profile_revision,
            compatibility,
            consent,
        } => {
            if !consent {
                return Err(ProviderError::ConsentRequired.into());
            }
            let rule = policy(paths, &mode, profile_id, profile_revision, &compatibility)?;
            ApplicationAdminResponse::Mutation(actions::set_application_group_policy(
                paths, &id, revision, rule, consent,
            )?)
        }
        ClearGroupRule {
            id,
            revision,
            consent,
        } => ApplicationAdminResponse::Mutation(actions::clear_application_group_policy(
            paths, &id, revision, consent,
        )?),
        PreflightApps { after } => ApplicationAdminResponse::PreflightApps(
            actions::application_preflight_apps(paths, after.as_deref())?,
        ),
        PreviewPreflight { input } => ApplicationAdminResponse::PreflightReview(
            actions::preview_application_preflight(paths, &input.into())?,
        ),
        Preflight { .. } => return Err(ProviderError::UnsupportedOperation.into()),
        PlanLaunch { id } => {
            ApplicationAdminResponse::Plan(actions::plan_application_launch(paths, &id)?)
        }
        EnvInit { consent } => ApplicationAdminResponse::Initialized {
            schema_version: actions::initialize_application_environment(paths, consent)?,
        },
        EnvList { id } => ApplicationAdminResponse::EnvPolicy(
            actions::list_application_env_overrides(paths, &id)?,
        ),
        EnvSet {
            id,
            revision,
            var,
            value_stdin,
            consent,
        } => {
            if !consent {
                return Err(ProviderError::ConsentRequired.into());
            }
            if !value_stdin {
                return Err(ProviderError::InvalidField("value_stdin").into());
            }
            let value = read_env_value_stdin()?;
            ApplicationAdminResponse::Mutation(actions::set_application_env_override(
                paths,
                SetApplicationEnvOverrideInput {
                    application_id: id,
                    revision,
                    variable: var,
                    operation: EnvOperationKind::Set,
                    value: Some(value),
                },
                consent,
            )?)
        }
        EnvUnset {
            id,
            revision,
            var,
            consent,
        } => ApplicationAdminResponse::Mutation(actions::set_application_env_override(
            paths,
            SetApplicationEnvOverrideInput {
                application_id: id,
                revision,
                variable: var,
                operation: EnvOperationKind::Unset,
                value: None,
            },
            consent,
        )?),
        EnvInherit {
            id,
            revision,
            var,
            consent,
        } => ApplicationAdminResponse::Mutation(actions::set_application_env_override(
            paths,
            SetApplicationEnvOverrideInput {
                application_id: id,
                revision,
                variable: var,
                operation: EnvOperationKind::Inherit,
                value: None,
            },
            consent,
        )?),
        EnvRemove {
            id,
            revision,
            var,
            consent,
        } => ApplicationAdminResponse::Mutation(actions::remove_application_env_override(
            paths, &id, revision, &var, consent,
        )?),
        EnvInspect { id } => {
            let session_env: BTreeMap<String, String> = std::env::vars().collect();
            ApplicationAdminResponse::EnvReport(actions::inspect_application_environment(
                paths,
                &id,
                &session_env,
            )?)
        }
        InspectIdentity { id } => ApplicationAdminResponse::IdentityReport(Box::new(
            actions::inspect_application_identity(paths, &id)?,
        )),
        InspectInstances { id } => ApplicationAdminResponse::InstanceObservation(
            actions::observe_application_instances(paths, &id)?,
        ),
        PreviewManagedLauncher { id } => ApplicationAdminResponse::ManagedLauncherPreview(
            Box::new(actions::preview_managed_launcher(paths, &id)?),
        ),
        LauncherStatus => {
            ApplicationAdminResponse::ManagedLauncherStatus(actions::list_managed_launchers(paths)?)
        }
        GuardedLaunch {
            id,
            expected_revision,
            expected_identity_digest,
            explicit_direct,
            consent,
            targets,
        } => {
            let session_env: BTreeMap<String, String> = std::env::vars().collect();
            let session = actions::execute_guarded_launch(
                paths,
                &GuardedLaunchRequest {
                    application_id: id,
                    expected_application_revision: expected_revision,
                    expected_identity_digest,
                    single_instance_policy: SingleInstanceLaunchPolicy::AllowIsolatedOnly,
                    explicit_direct_confirmed: explicit_direct,
                    launch_targets: targets,
                    consent,
                },
                &session_env,
            )?;
            ApplicationAdminResponse::GuardedLaunch(Box::new(session.receipt().clone()))
        }
    })
}

impl From<crate::commands::ApplicationPreflightArgs>
    for roxiproxy_core::providers::dto::ApplicationPreflightInput
{
    fn from(a: crate::commands::ApplicationPreflightArgs) -> Self {
        Self {
            application_id: a.id,
            profile_id: a.profile_id,
            profile_revision: a.profile_revision,
            host: a.host,
            port: a.port,
            timeout_ms: a.timeout_ms,
            alternative: a.alternative,
        }
    }
}
