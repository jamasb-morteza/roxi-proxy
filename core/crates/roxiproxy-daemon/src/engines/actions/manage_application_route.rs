use super::{Supervisor, prepare_saved_native};
use crate::engines::{
    dto::ApplicationRouteObservation,
    errors::SupervisorError,
    models::{ApplicationRoute, InstanceId, ListenerHealthPhase},
};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{
        actions::preview_application_preflight,
        dto::{ApplicationPreflightInput, ApplicationPreflightReview},
        models::{Destination, ProfileId},
    },
};
use std::time::Duration;

pub const APPLICATION_ROUTE_TTL: Duration = Duration::from_secs(60);

/// Create a fresh, owned scoped listener, not a reuse of another
/// diagnostic's endpoint or historical result. No app is spawned.
pub async fn prepare_application_route(
    supervisor: &mut Supervisor,
    paths: &AppPaths,
    id: InstanceId,
    input: ApplicationPreflightInput,
    review_token: &str,
    consent: bool,
) -> Result<ApplicationRoute, SupervisorError> {
    if !consent {
        return Err(SupervisorError::ConsentRequired);
    }
    let review = review_context(paths, &input)?;
    if review.review_token != review_token {
        return Err(SupervisorError::IdentityMismatch);
    }
    let profile_id = ProfileId::parse(&input.profile_id).map_err(SupervisorError::NativeProbe)?;
    let destination =
        Destination::new(&input.host, input.port).map_err(SupervisorError::NativeProbe)?;
    let session = prepare_saved_native(
        supervisor,
        paths.data_dir(),
        id,
        &profile_id,
        input.profile_revision,
        true,
    )?;
    // Construct the RAII owner before the first await. Cancellation during
    // bind revokes the exact session instead of leaving an orphan slot.
    let identity = session.identity().clone();
    let mut route =
        match ApplicationRoute::new(paths.clone(), input, review, session, APPLICATION_ROUTE_TTL) {
            Ok(route) => route,
            Err(error) => {
                supervisor.stop_native(&identity)?;
                return Err(error);
            }
        };
    route.access = Some(route.session.start_listener(destination, true).await?);
    check_current(&route)?;
    Ok(route)
}

fn review_context(
    paths: &AppPaths,
    input: &ApplicationPreflightInput,
) -> Result<ApplicationPreflightReview, SupervisorError> {
    preview_application_preflight(paths, input).map_err(SupervisorError::NativeProbe)
}

fn check_current(route: &ApplicationRoute) -> Result<(), SupervisorError> {
    route.current_access()?;
    if review_context(&route.paths, &route.input)? != route.review {
        return Err(SupervisorError::IdentityMismatch);
    }
    route.current_access()?;
    Ok(())
}

/// Reconcile the exact reviewed state before use. Failure withdraws this
/// owner, not another instance sharing a saved profile.
pub fn reconcile_application_route(route: &mut ApplicationRoute) -> Result<(), SupervisorError> {
    if let Err(error) = check_current(route) {
        route.close();
        return Err(error);
    }
    Ok(())
}

/// Fresh HTTPS observation through the very listener owned by this
/// application route. No external credential handoff or app launch.
pub async fn observe_application_route(
    route: &mut ApplicationRoute,
    consent: bool,
) -> Result<ApplicationRouteObservation, SupervisorError> {
    if !consent {
        return Err(SupervisorError::ConsentRequired);
    }
    route.checked = false;
    reconcile_application_route(route)?;
    let observed = route
        .session
        .probe_listener(
            route.current_access()?,
            Duration::from_millis(route.input.timeout_ms),
            true,
        )
        .await;
    let report = match observed {
        Ok(report) => report,
        Err(error) => {
            route.close();
            return Err(error);
        }
    };
    reconcile_application_route(route)?;
    let health = route.session.snapshot().health;
    let access = route.current_access()?;
    if report.identity != *route.identity()
        || report.listener_generation != access.generation
        || report.endpoint != access.endpoint
        || report.route_authorized
    {
        route.close();
        return Err(SupervisorError::IdentityMismatch);
    }
    let passed = report.observation.response_success
        && report.observation.route_verified
        && health.phase == ListenerHealthPhase::Passed;
    let result = ApplicationRouteObservation {
        review: route.review.clone(),
        instance_id: report.identity.id.as_str().into(),
        incarnation: report.identity.incarnation.as_str().into(),
        listener_generation: report.listener_generation.as_str().into(),
        observation: report.observation,
        scope: "owned_destination_scoped_listener",
        execution_authorized: false,
        direct_fallback: false,
    };
    if passed {
        route.checked = true
    } else {
        route.close()
    }
    Ok(result)
}

/// Trusted in-process consumer only. A successful scoped observation
/// permits a single new tunnel admission with independent explicit consent.
/// It does not authorize an arbitrary process or destination.
pub async fn open_application_route(
    route: &mut ApplicationRoute,
    consent: bool,
) -> Result<roxiproxy_core::providers::contracts::Tunnel, SupervisorError> {
    if !consent {
        return Err(SupervisorError::ConsentRequired);
    }
    reconcile_application_route(route)?;
    if !route.checked || route.session.snapshot().health.phase != ListenerHealthPhase::Passed {
        return Err(SupervisorError::NotReady);
    }
    // Consume this owner's observation before the first network await.
    // Generic monitoring observations alone never satisfy this gate.
    route.checked = false;
    let opened = route
        .session
        .open_scoped_tunnel(
            route.current_access()?,
            Duration::from_millis(route.input.timeout_ms),
        )
        .await;
    let tunnel = match opened {
        Ok(tunnel) => tunnel,
        Err(error) => {
            route.close();
            return Err(error);
        }
    };
    reconcile_application_route(route)?;
    Ok(tunnel)
}
