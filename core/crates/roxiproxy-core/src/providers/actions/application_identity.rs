use crate::{
    paths::AppPaths,
    providers::{
        adapters::applications::{launcher_resolution, scope_attribution},
        dto::{
            ApplicationInstanceObservationReport, LauncherResolutionReport,
            OwnedScopeAttributionReport,
        },
        errors::ProviderError,
        models::OwnedScopeAnchor,
    },
};
use std::path::{Path, PathBuf};

pub fn inspect_application_identity(
    paths: &AppPaths,
    app_id: &str,
) -> Result<LauncherResolutionReport, ProviderError> {
    launcher_resolution::resolve_application_identity_for_paths(paths, app_id)
}

pub fn inspect_application_identity_from_roots(
    home: &Path,
    roots: &[PathBuf],
    app_id: &str,
    path_env: Option<&str>,
) -> Result<LauncherResolutionReport, ProviderError> {
    launcher_resolution::resolve_application_identity_from_roots(home, roots, app_id, path_env)
}

pub fn observe_application_instances(
    paths: &AppPaths,
    app_id: &str,
) -> Result<ApplicationInstanceObservationReport, ProviderError> {
    let report = inspect_application_identity(paths, app_id)?;
    observe_application_instances_for_report(&report)
}

pub fn observe_application_instances_for_report(
    report: &LauncherResolutionReport,
) -> Result<ApplicationInstanceObservationReport, ProviderError> {
    scope_attribution::observe_application_instances_for_report(report)
}

pub fn attribute_owned_scope(
    anchor: &OwnedScopeAnchor,
) -> Result<OwnedScopeAttributionReport, ProviderError> {
    scope_attribution::attribute_owned_scope(anchor)
}
