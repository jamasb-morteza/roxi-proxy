use crate::{
    paths::AppPaths,
    providers::{
        adapters::applications::discover_applications,
        dto::{ApplicationPolicyInfo, ApplicationPreflightInput, ApplicationPreflightReview},
        errors::ProviderError,
        models::{ApplicationId, ApplicationMode, Destination, EngineId, ProfileId, Protocol},
        repositories::SqliteProfiles,
    },
};

/// Review a single explicitly selected profile, never a fallback or route grant.
/// All database policy rows and the selected profile are read in one transaction.
pub fn preview_application_preflight(
    paths: &AppPaths,
    input: &ApplicationPreflightInput,
) -> Result<ApplicationPreflightReview, ProviderError> {
    if !(100..=30000).contains(&input.timeout_ms) || input.profile_revision == 0 {
        return Err(ProviderError::InvalidField("preflight_timeout_or_revision"));
    }
    let id = ApplicationId::parse(&input.application_id)?;
    let profile_id = ProfileId::parse(&input.profile_id)?;
    let destination = Destination::new(&input.host, input.port)?;
    let store = SqliteProfiles::open_existing(paths.data_dir())?;
    let snapshot = store.application_preflight_snapshot(&id, &profile_id)?;
    if snapshot.selected.revision != input.profile_revision {
        return Err(ProviderError::Conflict);
    }
    if snapshot.selected.spec.engine != EngineId::Native
        || !matches!(
            snapshot.selected.spec.protocol,
            Protocol::Http | Protocol::Https | Protocol::Socks5
        )
    {
        return Err(ProviderError::UnsupportedProvider);
    }
    let effective = snapshot.effective();
    let matches_policy = effective.is_some_and(|p| {
        matches!(
            p.mode,
            ApplicationMode::Automatic | ApplicationMode::ApplicationProxy
        ) && p.profile_id.as_ref() == Some(&profile_id)
            && p.profile_revision == Some(input.profile_revision)
    });
    // A one-shot alternative is explicit; it never replaces the saved rule.
    if !matches_policy && !input.alternative {
        return Err(ProviderError::Conflict);
    }
    let discovered = discover_applications()?
        .into_iter()
        .find(|app| app.id == id.as_str())
        .ok_or(ProviderError::NotFound)?;
    if discovered.executable.is_none() {
        return Err(ProviderError::InvalidField(
            "application_executable_unavailable",
        ));
    }
    let policy = effective.map(|p| ApplicationPolicyInfo {
        profile_id: p.profile_id.as_ref().map(|id| id.as_str().into()),
        profile_revision: p.profile_revision,
        mode: p.mode,
        compatibility: p.compatibility,
    });
    let group_id = snapshot.group.as_ref().map(|g| g.id.as_str().to_owned());
    let group_revision = snapshot.group.as_ref().map(|g| g.revision);
    let source = if snapshot.group_policy.is_some() {
        Some("group")
    } else if effective.is_some() {
        Some("application")
    } else {
        None
    };
    let selection = if input.alternative {
        "explicit_alternative"
    } else {
        "effective_policy"
    };
    // Checksum for exact reviewed context, not an authorization secret.
    // No credentials or raw desktop arguments enter the review or its digest.
    let bytes = serde_json::to_vec(&(
        "roxiproxy-application-preflight-v1",
        id.as_str(),
        snapshot.application.revision,
        &group_id,
        group_revision,
        source,
        &policy,
        profile_id.as_str(),
        snapshot.selected.revision,
        &snapshot.selected.spec,
        snapshot.selected.has_credential,
        destination.authority(),
        input.timeout_ms,
        selection,
        &discovered.executable,
        &discovered.desktop_file,
    ))
    .map_err(|_| ProviderError::Storage)?;
    let review_token = hex::encode(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref());
    Ok(ApplicationPreflightReview {
        schema_version: 1,
        application_id: id.as_str().into(),
        application_revision: snapshot.application.revision,
        group_id,
        group_revision,
        effective_source: source,
        effective_policy: policy,
        profile_id: profile_id.as_str().into(),
        profile_revision: input.profile_revision,
        profile_label: snapshot.selected.spec.label,
        destination: destination.authority(),
        timeout_ms: input.timeout_ms,
        selection,
        review_token,
        execution_authorized: false,
        direct_fallback: false,
    })
}

pub fn application_preflight_apps(
    paths: &AppPaths,
    after: Option<&str>,
) -> Result<crate::providers::dto::ApplicationPreflightApps, ProviderError> {
    let after = after.map(ApplicationId::parse).transpose()?;
    SqliteProfiles::open_existing(paths.data_dir())?.application_preflight_apps(after.as_ref())
}
