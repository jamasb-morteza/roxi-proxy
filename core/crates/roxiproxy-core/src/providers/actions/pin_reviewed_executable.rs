use super::preview_application_preflight;
use crate::{
    paths::AppPaths,
    providers::{
        adapters::applications::discover_application_for_paths,
        dto::{ApplicationPreflightInput, ApplicationPreflightReview},
        errors::ProviderError,
        models::ReviewedExecutable,
    },
};

/// An execution identity precondition, not a launch or route grant.
/// Recheck the exact reviewed context around descriptor acquisition.
pub fn pin_reviewed_executable(
    paths: &AppPaths,
    input: &ApplicationPreflightInput,
    review: &ApplicationPreflightReview,
    consent: bool,
) -> Result<ReviewedExecutable, ProviderError> {
    if !consent {
        return Err(ProviderError::InvalidField("launch_consent"));
    }
    if &preview_application_preflight(paths, input)? != review {
        return Err(ProviderError::Conflict);
    }
    let app = discover_application_for_paths(paths, &input.application_id)?;
    let path = app
        .executable
        .ok_or(ProviderError::InvalidField("reviewed_executable"))?;
    let pinned = ReviewedExecutable::capture(std::path::Path::new(&path))?;
    if &preview_application_preflight(paths, input)? != review {
        return Err(ProviderError::Conflict);
    }
    pinned.verify()?;
    Ok(pinned)
}
