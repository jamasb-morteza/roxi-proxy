//! Fail-closed `V2RoutePlanResolver` backed by an explicit registry of
//! operator/adapter-approved `(profile_id, profile_revision, bridge_generation)`
//! route plans (`RP-06B.07`). Untrusted IPC callers never submit raw routes or
//! arbitrary interface names directly.
use crate::{contracts::V2RoutePlanResolver, models::SelectedProviderPlan};
use roxiproxy_ipc::dto::{
    NetworkHelperRefusalCode, ProviderBridgeBindingV2Dto, is_sha256_hex, is_valid_ifname,
};
use std::{collections::HashMap, sync::Mutex};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ApprovedPlanKey {
    profile_id: String,
    profile_revision: u64,
    bridge_generation: String,
}

impl ApprovedPlanKey {
    fn from_binding(binding: &ProviderBridgeBindingV2Dto) -> Self {
        Self {
            profile_id: binding.profile_id.clone(),
            profile_revision: binding.profile_revision,
            bridge_generation: binding.bridge_generation.clone(),
        }
    }
}

#[derive(Debug, Default)]
pub struct HostV2RoutePlanResolver {
    plans: Mutex<HashMap<ApprovedPlanKey, (String, SelectedProviderPlan)>>,
}

impl HostV2RoutePlanResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers one explicitly validated `(binding, plan)` entry.
    /// Rejects invalid bindings, unsafe interface names, or invalid route plans.
    pub fn register_approved_plan(
        &self,
        binding: &ProviderBridgeBindingV2Dto,
        plan: SelectedProviderPlan,
    ) -> Result<(), NetworkHelperRefusalCode> {
        if !binding.validate()
            || !is_valid_ifname(&binding.egress_ifname)
            || plan.validate().is_err()
            || plan.egress_ifname != binding.egress_ifname
            || plan.ipv4.is_some() != binding.has_ipv4
            || plan.ipv6.is_some() != binding.has_ipv6
        {
            return Err(NetworkHelperRefusalCode::InvalidRequest);
        }
        let mut guard = self
            .plans
            .lock()
            .map_err(|_| NetworkHelperRefusalCode::ForeignObjectConflict)?;
        guard.insert(
            ApprovedPlanKey::from_binding(binding),
            (binding.bridge_digest.clone(), plan),
        );
        Ok(())
    }

    /// Removes all approved plans bound to a revoked or edited profile ID.
    pub fn revoke_profile_plans(&self, profile_id: &str) {
        if let Ok(mut guard) = self.plans.lock() {
            guard.retain(|key, _| key.profile_id != profile_id);
        }
    }

    /// Removes one specific approved `(profile_id, profile_revision, bridge_generation)` entry.
    pub fn revoke_binding(&self, binding: &ProviderBridgeBindingV2Dto) {
        if let Ok(mut guard) = self.plans.lock() {
            guard.remove(&ApprovedPlanKey::from_binding(binding));
        }
    }

    pub fn approved_count(&self) -> usize {
        self.plans.lock().map(|g| g.len()).unwrap_or(0)
    }
}

impl V2RoutePlanResolver for HostV2RoutePlanResolver {
    fn resolve_route_plan(
        &self,
        binding: &ProviderBridgeBindingV2Dto,
        route_spec_digest: &str,
    ) -> Result<SelectedProviderPlan, NetworkHelperRefusalCode> {
        if !binding.validate()
            || !is_sha256_hex(route_spec_digest)
            || !is_valid_ifname(&binding.egress_ifname)
        {
            return Err(NetworkHelperRefusalCode::InvalidRequest);
        }
        let guard = self
            .plans
            .lock()
            .map_err(|_| NetworkHelperRefusalCode::ForeignObjectConflict)?;
        let Some((expected_digest, plan)) = guard.get(&ApprovedPlanKey::from_binding(binding))
        else {
            return Err(NetworkHelperRefusalCode::ForeignObjectConflict);
        };
        if expected_digest != &binding.bridge_digest {
            return Err(NetworkHelperRefusalCode::RevisionStale);
        }
        if plan.egress_ifname != binding.egress_ifname
            || plan.ipv4.is_some() != binding.has_ipv4
            || plan.ipv6.is_some() != binding.has_ipv6
            || plan.validate().is_err()
        {
            return Err(NetworkHelperRefusalCode::InvalidRequest);
        }
        Ok(plan.clone())
    }
}
