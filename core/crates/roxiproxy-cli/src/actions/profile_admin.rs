use crate::{
    commands::ProfileAdminCommand,
    dto::{ErrorResponse, ProfileAdminResponse},
};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{
        actions::{
            apply_metadata_reimport, apply_profile_metadata, create_profile, delete_profile,
            initialize_probe_history, initialize_session_probe_history, preview_metadata_reimport,
            preview_profile_metadata, probe_history, session_probe_history, show_profile,
            update_profile,
        },
        dto::MAX_PREVIEW_BYTES,
        errors::ProviderError,
        models::{Destination, ProfileId, ProfileSpec, SessionProbeScope},
    },
};
use std::io::{self, Read};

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
fn read_batch() -> Result<Vec<u8>, ProviderError> {
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_PREVIEW_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::InvalidField("preview"))?;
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
        InitSessionHistory { consent } => {
            initialize_session_probe_history(data, consent)?;
            ProfileAdminResponse::Initialized { schema_version: 8 }
        }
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
