use crate::{
    commands::ProfileAdminCommand,
    dto::{ErrorResponse, ProfileAdminResponse},
};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{
        actions::{
            DesktopClient, apply_client_import, apply_link_file, apply_link_import,
            apply_metadata_reimport, apply_profile_metadata, create_manual_connection,
            create_profile, delete_profile, initialize_probe_history,
            initialize_session_probe_history, preview_client_import, preview_link_file,
            preview_link_import, preview_manual_connection, preview_metadata_reimport,
            preview_profile_metadata, probe_history, rename_profile, session_probe_history,
            show_profile, update_profile,
        },
        dto::{MAX_MANUAL_CONNECTION_BYTES, MAX_PREVIEW_BYTES, MAX_SUBSCRIPTION_IMPORT_BYTES},
        errors::ProviderError,
        models::{Destination, ProfileId, ProfileSpec, SessionProbeScope},
    },
};
use std::io::{self, Read};
use zeroize::Zeroizing;

const MAX_INPUT: u64 = 4096;
fn read_spec() -> Result<ProfileSpec, ProviderError> {
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_INPUT + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::InvalidField("spec"))?;
    if raw.len() as u64 > MAX_INPUT {
        return Err(ProviderError::InvalidField("spec"));
    }
    // Unknown fields (including secret/password) are refused. No raw
    // input or parser diagnostics are emitted to stdout/stderr.
    serde_json::from_slice(&raw).map_err(|_| ProviderError::InvalidField("spec"))
}
fn read_manual_connection() -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    let mut raw = Zeroizing::new(Vec::new());
    io::stdin()
        .lock()
        .take(MAX_MANUAL_CONNECTION_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::InvalidField("manual_connection"))?;
    if raw.len() > MAX_MANUAL_CONNECTION_BYTES {
        return Err(ProviderError::InvalidField("manual_connection"));
    }
    Ok(raw)
}
fn read_batch() -> Result<Vec<u8>, ProviderError> {
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_PREVIEW_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::InvalidField("preview"))?;
    Ok(raw)
}
fn read_links_stdin() -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    let mut raw = Zeroizing::new(Vec::new());
    io::stdin()
        .lock()
        .take(MAX_SUBSCRIPTION_IMPORT_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::InvalidField("link"))?;
    if raw.len() > MAX_SUBSCRIPTION_IMPORT_BYTES {
        return Err(ProviderError::InvalidField("link_size"));
    }
    Ok(raw)
}
fn consent_check(consent: bool) -> Result<(), ProviderError> {
    if consent {
        Ok(())
    } else {
        Err(ProviderError::ConsentRequired)
    }
}
pub fn run(
    paths: &AppPaths,
    command: ProfileAdminCommand,
) -> Result<ProfileAdminResponse, ErrorResponse> {
    let data = paths.data_dir();
    use ProfileAdminCommand::*;
    Ok(match command {
        InitSessionHistory { consent } => ProfileAdminResponse::Initialized {
            schema_version: initialize_session_probe_history(data, consent)?,
        },
        SessionHistory {
            id,
            revision,
            instance_id,
            incarnation,
            host,
            port,
            limit,
            before,
        } => ProfileAdminResponse::SessionHistory(Box::new(session_probe_history(
            data,
            &SessionProbeScope::new(
                ProfileId::parse(&id)?,
                revision,
                &instance_id,
                &incarnation,
                Destination::new(&host, port)?,
            )?,
            limit,
            before,
        )?)),
        InitProbeHistory { consent } => ProfileAdminResponse::Initialized {
            schema_version: initialize_probe_history(data, consent)?,
        },
        ProbeHistory {
            id,
            revision,
            host,
            port,
            limit,
            before,
        } => ProfileAdminResponse::ProbeHistory(Box::new(probe_history(
            data,
            &ProfileId::parse(&id)?,
            revision,
            &Destination::new(&host, port)?,
            limit,
            before,
        )?)),
        PreviewImport => {
            ProfileAdminResponse::Preview(preview_profile_metadata(data, &read_batch()?)?)
        }
        ApplyImport {
            review_token,
            consent,
        } => {
            consent_check(consent)?;
            ProfileAdminResponse::Imported(apply_profile_metadata(
                data,
                &read_batch()?,
                &review_token,
                consent,
            )?)
        }
        PreviewReimport => {
            ProfileAdminResponse::ReimportPreview(preview_metadata_reimport(data, &read_batch()?)?)
        }
        ApplyReimport {
            review_token,
            consent,
        } => {
            consent_check(consent)?;
            ProfileAdminResponse::Reimported(apply_metadata_reimport(
                data,
                &read_batch()?,
                &review_token,
                consent,
            )?)
        }
        Show { id } => ProfileAdminResponse::Profile(show_profile(data, &ProfileId::parse(&id)?)?),
        Create { consent } => {
            consent_check(consent)?;
            ProfileAdminResponse::Profile(create_profile(data, &read_spec()?, consent)?)
        }
        PreviewManual => {
            let raw = read_manual_connection()?;
            ProfileAdminResponse::ManualPreview(Box::new(preview_manual_connection(data, &raw)?))
        }
        SshDiscoverHostKey { host, port } => {
            let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
            ProfileAdminResponse::SshHostKey(
                roxiproxy_core::providers::actions::discover_ssh_host_key(
                    home.as_deref(),
                    &host,
                    port,
                )?,
            )
        }
        CreateManual {
            review_token,
            consent,
        } => {
            consent_check(consent)?;
            let raw = read_manual_connection()?;
            ProfileAdminResponse::ManualCreated(Box::new(create_manual_connection(
                data,
                &raw,
                &review_token,
                consent,
            )?))
        }
        PreviewLinks { file, label } => ProfileAdminResponse::LinkPreview(match file {
            Some(path) => preview_link_file(data, &path, label.as_deref())?,
            None => preview_link_import(data, &read_links_stdin()?, label.as_deref())?,
        }),
        ApplyLinks {
            file,
            label,
            review_token,
            consent,
        } => {
            consent_check(consent)?;
            ProfileAdminResponse::LinkImported(match file {
                Some(path) => {
                    apply_link_file(data, &path, label.as_deref(), &review_token, consent)?
                }
                None => apply_link_import(
                    data,
                    &read_links_stdin()?,
                    label.as_deref(),
                    &review_token,
                    consent,
                )?,
            })
        }
        PreviewClient { client, path } => ProfileAdminResponse::LinkPreview(preview_client_import(
            data,
            DesktopClient::parse(&client)?,
            path.as_deref(),
        )?),
        ApplyClient {
            client,
            path,
            review_token,
            consent,
        } => {
            consent_check(consent)?;
            ProfileAdminResponse::LinkImported(apply_client_import(
                data,
                DesktopClient::parse(&client)?,
                path.as_deref(),
                &review_token,
                consent,
            )?)
        }
        Update {
            id,
            revision,
            consent,
        } => {
            consent_check(consent)?;
            let id = ProfileId::parse(&id)?;
            if revision == 0 {
                return Err(ProviderError::InvalidField("revision").into());
            }
            ProfileAdminResponse::Profile(update_profile(
                data,
                &id,
                revision,
                &read_spec()?,
                consent,
            )?)
        }
        Rename {
            id,
            revision,
            label,
            consent,
        } => {
            consent_check(consent)?;
            let id = ProfileId::parse(&id)?;
            ProfileAdminResponse::Profile(rename_profile(data, &id, revision, &label, consent)?)
        }
        Delete {
            id,
            revision,
            consent,
        } => {
            consent_check(consent)?;
            let id = ProfileId::parse(&id)?;
            delete_profile(data, &id, revision, consent)?;
            ProfileAdminResponse::Deleted {
                id: id.as_str().into(),
                revision,
                state: "deleted",
            }
        }
    })
}
