use crate::{
    adapters::exists, dto::InstallationPlan, errors::InstallError, models::BootstrapPolicy,
};
use roxiproxy_release::actions::verify_release;
use std::path::Path;

/// Read-only preflight. No download, no writes. The actual installer verifies again.
pub fn plan_installation(
    bundle: &Path,
    policy: &BootstrapPolicy,
) -> Result<InstallationPlan, InstallError> {
    let mut plan = InstallationPlan {
        version: policy.trust.expected_version.to_string(),
        target: policy.trust.expected_target.clone(),
        source: "unavailable",
        payload_bytes: None,
        detail: None,
    };
    if exists(bundle)? {
        match verify_release(bundle, &policy.trust) {
            Ok(release) => {
                plan.source = "bundled";
                plan.payload_bytes = Some(
                    release
                        .artifacts()
                        .iter()
                        .map(|a| a.bytes().len() as u64)
                        .sum::<u64>()
                        + release.manifest_bytes().len() as u64
                        + release.signature_bytes().len() as u64,
                );
            }
            Err(error) => plan.detail = Some(error.code()),
        }
    } else if policy.download_base.is_some() {
        plan.source = "online";
    } else {
        plan.detail = Some("PAYLOAD_UNAVAILABLE");
    }
    Ok(plan)
}
