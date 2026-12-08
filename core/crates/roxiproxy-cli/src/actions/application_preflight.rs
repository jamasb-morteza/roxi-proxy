use crate::dto::{ApplicationPreflightResult, ErrorResponse};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{
        actions::preview_application_preflight, dto::ApplicationPreflightInput,
        errors::ProviderError,
    },
};

pub async fn run(
    paths: &AppPaths,
    input: ApplicationPreflightInput,
    review_token: &str,
    consent: bool,
) -> Result<ApplicationPreflightResult, ErrorResponse> {
    if !consent {
        return Err(ProviderError::ConsentRequired.into());
    }
    if review_token.len() != 64
        || !review_token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProviderError::InvalidField("preflight_review_token").into());
    }
    let review = preview_application_preflight(paths, &input)?;
    if review.review_token != review_token {
        return Err(ProviderError::Conflict.into());
    }
    // Reuse the existing revision-checked native probe path and its opt-in
    // history semantics. No new listener, credential interface or app spawn.
    let result = super::probe_saved_native(
        paths,
        &input.profile_id,
        input.profile_revision,
        &input.host,
        input.port,
        input.timeout_ms,
        true,
    )
    .await;
    let policy_current =
        preview_application_preflight(paths, &input).is_ok_and(|after| after == review);
    let (state, error_code, observation) = if !policy_current {
        ("invalidated", Some("PREFLIGHT_CONTEXT_CHANGED"), None)
    } else {
        match result {
            Ok(observation) if observation.route_verified && observation.response_success => {
                ("probe_passed", None, Some(observation))
            }
            Ok(observation) => (
                "probe_failed",
                Some("PROBE_HTTP_STATUS_FAILED"),
                Some(observation),
            ),
            Err(error) => ("probe_failed", Some(error.code), None),
        }
    };
    Ok(ApplicationPreflightResult {
        review,
        state,
        error_code,
        observation,
        policy_current,
        route_scope: "selected_profile_https_diagnostic",
        execution_authorized: false,
        direct_fallback: false,
    })
}
