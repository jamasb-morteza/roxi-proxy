use crate::{
    commands::SubscriptionAdminCommand,
    dto::{ErrorResponse, SubscriptionAdminResponse},
};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{
        actions::{
            apply_subscription_file, apply_subscription_import, apply_subscription_refresh,
            assess_refresh_schedule, assess_saved_refresh_policy, create_subscription,
            delete_subscription, detached_references, initialize_detached_references,
            initialize_refresh_policy, initialize_subscription_history, initialize_subscriptions,
            list_subscriptions, preview_subscription_file, preview_subscription_import,
            preview_subscription_refresh, rename_subscription, replace_subscription_references,
            saved_refresh_policy, set_refresh_policy, show_subscription, subscription_history,
        },
        dto::{MAX_PREVIEW_BYTES, MAX_SUBSCRIPTION_IMPORT_BYTES},
        errors::ProviderError,
        models::{
            MAX_SUBSCRIPTION_REFERENCES, ProfileId, RefreshPolicy, SubscriptionId,
            SubscriptionReference, validate_source_key,
        },
    },
};
use zeroize::Zeroizing;

fn read_snapshot() -> Result<Vec<u8>, ProviderError> {
    use std::io::Read;
    let mut raw = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_PREVIEW_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::InvalidField("refresh_snapshot"))?;
    Ok(raw)
}
fn read_import_source() -> Result<Zeroizing<String>, ProviderError> {
    use std::io::Read;
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(MAX_SUBSCRIPTION_IMPORT_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::InvalidField("subscription"))?;
    if raw.len() > MAX_SUBSCRIPTION_IMPORT_BYTES {
        return Err(ProviderError::InvalidField("subscription_size"));
    }
    match String::from_utf8(std::mem::take(&mut *raw)) {
        Ok(source) => Ok(Zeroizing::new(source)),
        Err(error) => {
            let _bytes = Zeroizing::new(error.into_bytes());
            Err(ProviderError::InvalidField("subscription"))
        }
    }
}
pub fn run(
    paths: &AppPaths,
    command: SubscriptionAdminCommand,
) -> Result<SubscriptionAdminResponse, ErrorResponse> {
    let data = paths.data_dir();
    use SubscriptionAdminCommand::*;
    Ok(match command {
        InitDetached { consent } => SubscriptionAdminResponse::Initialized {
            schema_version: initialize_detached_references(data, consent)?,
        },
        Detached { id, limit, after } => SubscriptionAdminResponse::Detached(detached_references(
            data,
            &SubscriptionId::parse(&id)?,
            limit,
            after.as_deref(),
        )?),
        InitPolicy { consent } => SubscriptionAdminResponse::Initialized {
            schema_version: initialize_refresh_policy(data, consent)?,
        },
        ShowPolicy { id } => SubscriptionAdminResponse::Policy(saved_refresh_policy(
            data,
            &SubscriptionId::parse(&id)?,
        )?),
        SetPolicy {
            id,
            revision,
            enabled,
            interval_seconds,
            retry_base_seconds,
            retry_limit,
            consent,
        } => SubscriptionAdminResponse::Policy(set_refresh_policy(
            data,
            &SubscriptionId::parse(&id)?,
            revision,
            enabled,
            RefreshPolicy::new(interval_seconds, retry_base_seconds, retry_limit)?,
            consent,
        )?),
        AssessPolicy { id } => SubscriptionAdminResponse::Schedule(assess_saved_refresh_policy(
            data,
            &SubscriptionId::parse(&id)?,
        )?),
        InitHistory { consent } => SubscriptionAdminResponse::Initialized {
            schema_version: initialize_subscription_history(data, consent)?,
        },
        History { id, limit, before } => SubscriptionAdminResponse::History(subscription_history(
            data,
            &SubscriptionId::parse(&id)?,
            limit,
            before,
        )?),
        RefreshSchedule {
            id,
            interval_seconds,
            retry_base_seconds,
            retry_limit,
        } => SubscriptionAdminResponse::Schedule(assess_refresh_schedule(
            data,
            &SubscriptionId::parse(&id)?,
            RefreshPolicy::new(interval_seconds, retry_base_seconds, retry_limit)?,
        )?),
        PreviewRefresh { file } => SubscriptionAdminResponse::RefreshPreview(match file {
            Some(path) => preview_subscription_file(data, &path)?,
            None => preview_subscription_refresh(data, &read_snapshot()?)?,
        }),
        ApplyRefresh {
            file,
            review_token,
            consent,
        } => {
            if !consent {
                return Err(ProviderError::ConsentRequired.into());
            }
            SubscriptionAdminResponse::Refreshed(match file {
                Some(path) => apply_subscription_file(data, &path, &review_token, consent)?,
                None => {
                    apply_subscription_refresh(data, &read_snapshot()?, &review_token, consent)?
                }
            })
        }
        PreviewImport => SubscriptionAdminResponse::ImportPreview(preview_subscription_import(
            data,
            &read_import_source()?,
        )?),
        ApplyImport {
            review_token,
            consent,
        } => SubscriptionAdminResponse::Imported(apply_subscription_import(
            data,
            &read_import_source()?,
            &review_token,
            consent,
        )?),
        Init { consent } => SubscriptionAdminResponse::Initialized {
            schema_version: initialize_subscriptions(data, consent)?,
        },
        Create { label, consent } => {
            SubscriptionAdminResponse::Subscription(create_subscription(data, &label, consent)?)
        }
        Show { id } => SubscriptionAdminResponse::Subscription(show_subscription(
            data,
            &SubscriptionId::parse(&id)?,
        )?),
        List { limit, after } => SubscriptionAdminResponse::Page(list_subscriptions(
            data,
            limit,
            after
                .as_deref()
                .map(SubscriptionId::parse)
                .transpose()?
                .as_ref(),
        )?),
        Rename {
            id,
            revision,
            label,
            consent,
        } => SubscriptionAdminResponse::Subscription(rename_subscription(
            data,
            &SubscriptionId::parse(&id)?,
            revision,
            &label,
            consent,
        )?),
        ReplaceReferences {
            id,
            revision,
            reference,
            consent,
        } => {
            if !consent {
                return Err(ProviderError::ConsentRequired.into());
            }
            if reference.len() > MAX_SUBSCRIPTION_REFERENCES {
                return Err(ProviderError::InvalidField("subscription_references").into());
            }
            let references = reference
                .iter()
                .map(|value| {
                    let (key, pid) = value
                        .split_once('=')
                        .ok_or(ProviderError::InvalidField("subscription_reference"))?;
                    validate_source_key(key)?;
                    Ok(SubscriptionReference {
                        source_key: key.into(),
                        profile_id: ProfileId::parse(pid)?,
                    })
                })
                .collect::<Result<Vec<_>, ProviderError>>()?;
            SubscriptionAdminResponse::Subscription(replace_subscription_references(
                data,
                &SubscriptionId::parse(&id)?,
                revision,
                &references,
                consent,
            )?)
        }
        Delete {
            id,
            revision,
            consent,
        } => {
            let id = SubscriptionId::parse(&id)?;
            delete_subscription(data, &id, revision, consent)?;
            SubscriptionAdminResponse::Deleted {
                id: id.as_str().into(),
                revision,
                state: "deleted",
            }
        }
    })
}
