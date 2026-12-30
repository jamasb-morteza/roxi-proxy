//! Attested, anchored-namespace selected-provider route backend.
//!
//! Operates strictly inside a pinned private netns (`AnchorLocation`, `HostScope`,
//! and `ProvisionPhase::RouteAssociated`), derives boot-local generation-bound
//! resource IDs, validates every `nft -j` and `ip -N -j` object strictly, and
//! never deletes routes/rules by numeric ID without cryptographic nft proof.
use super::{
    host_attestation::{
        HostScope, PinnedNetwork, boot_id, mapped_parent_uid, require_host_controller,
        trusted_directory,
    },
    provision_ledger::{ProvisionLedger, private_directory, validate_key},
    provisioned_namespace::{ProvisionedNamespace, provision_marker, scope_empty, scope_path},
};
use crate::{
    contracts::{BackendError, RecoveryOutcome, RouteBackend},
    models::{
        AnchoredRouteIdentity, Ipv4RouteTarget, Ipv6RouteTarget, ProvisionPhase, ProvisionRecord,
        RouteKey, RouteSpec, SelectedProviderPlan,
    },
};
use ring::digest::{SHA256, digest};
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const BINDING_DIR: &str = "anchored-routes";
const BINDING_LIMIT: u64 = 8192;
const HOST_SLICE_PARENT: &str = "/sys/fs/cgroup/roxiproxy.slice";
const ROUTE_PRIO_MANGLE: i64 = -150;
const ROUTE_METRIC_DEFAULT: u64 = 32767;
const ROUTE_METRIC_SELECTED: u64 = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RouteBinding {
    pub version: u16,
    pub spec: RouteSpec,
    pub identity: AnchoredRouteIdentity,
    pub plan: SelectedProviderPlan,
    pub egress_ifindex: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteBindingEnvelope {
    binding: RouteBinding,
    checksum: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InetMode {
    Blocked,
    Active,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NftRouteState {
    inet_handle: Option<u64>,
    inet_mode: Option<InetMode>,
    ip_handle: Option<u64>,
    ip6_handle: Option<u64>,
}

impl NftRouteState {
    fn has_any_owned_table(self) -> bool {
        self.inet_handle.is_some() || self.ip_handle.is_some() || self.ip6_handle.is_some()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct FamilyIpState {
    unreachable_default: bool,
    selected_route: bool,
    rule: bool,
}

impl FamilyIpState {
    fn is_empty(self) -> bool {
        !self.unreachable_default && !self.selected_route && !self.rule
    }

    fn is_complete(self) -> bool {
        self.unreachable_default && self.selected_route && self.rule
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct IpRouteState {
    v4: FamilyIpState,
    v6: FamilyIpState,
}

impl IpRouteState {
    fn has_any(self) -> bool {
        !self.v4.is_empty() || !self.v6.is_empty()
    }
}

struct SlotRuntime {
    binding: RouteBinding,
    record: ProvisionRecord,
    scope_path: PathBuf,
}

pub struct AnchoredRouteBackend {
    state: PathBuf,
    cgroup_parent: PathBuf,
    allowed_uid: u32,
    boot: [u8; 16],
    fixture: bool,
    provision_ledger: ProvisionLedger,
    pending: Option<(RouteSpec, SelectedProviderPlan)>,
    active_slots: HashMap<RouteKey, SlotRuntime>,
    reconciled_keys: HashSet<RouteKey>,
    same_boot_released_keys: HashSet<RouteKey>,
}

impl AnchoredRouteBackend {
    /// Production host entrypoint: enforces root controller identity, trusted
    /// directory ancestry, dedicated host cgroup slice, and non-zero user UID.
    pub fn new(
        state: &Path,
        allowed_uid: u32,
        pending: Option<(RouteSpec, SelectedProviderPlan)>,
    ) -> Result<Self, BackendError> {
        require_host_controller()?;
        trusted_directory(state)?;
        let cgroup_parent = PathBuf::from(HOST_SLICE_PARENT);
        trusted_directory(&cgroup_parent)?;
        Self::open_inner(state, cgroup_parent, allowed_uid, false, pending)
    }

    /// Isolated QA fixture entrypoint: enforces mapped non-root user/mount/net
    /// namespaces and delegated systemd user scope without mutating host state.
    pub fn for_fixture(
        state: &Path,
        allowed_uid: u32,
        pending: Option<(RouteSpec, SelectedProviderPlan)>,
    ) -> Result<Self, BackendError> {
        crate::actions::native_fixture_launcher::check_fixture_context()?;
        private_directory(state)?;
        let cgroup_parent = ProvisionedNamespace::fixture_parent()?;
        if allowed_uid != mapped_parent_uid()? {
            return Err(BackendError);
        }
        Self::open_inner(state, cgroup_parent, allowed_uid, true, pending)
    }

    fn open_inner(
        state: &Path,
        cgroup_parent: PathBuf,
        allowed_uid: u32,
        fixture: bool,
        pending: Option<(RouteSpec, SelectedProviderPlan)>,
    ) -> Result<Self, BackendError> {
        if allowed_uid == 0 || allowed_uid == u32::MAX {
            return Err(BackendError);
        }
        if let Some((spec, plan)) = &pending {
            validate_key(spec.key)?;
            if spec.owner.peer.uid != allowed_uid || spec.owner.boot_id != boot_id()? {
                return Err(BackendError);
            }
            plan.validate()?;
        }
        // Global lock ordering invariant: ProvisionLedger MUST be locked before OwnershipJournal.
        let provision_ledger = ProvisionLedger::open(state)?;
        provision_ledger.retire_prior_boots()?;
        Ok(Self {
            state: state.to_path_buf(),
            cgroup_parent,
            allowed_uid,
            boot: boot_id()?,
            fixture,
            provision_ledger,
            pending,
            active_slots: HashMap::new(),
            reconciled_keys: HashSet::new(),
            same_boot_released_keys: HashSet::new(),
        })
    }

    fn verify_context(&self) -> Result<(), BackendError> {
        if boot_id()? != self.boot {
            return Err(BackendError);
        }
        if self.fixture {
            crate::actions::native_fixture_launcher::check_fixture_context()?;
            private_directory(&self.state)?;
            if self.cgroup_parent != ProvisionedNamespace::fixture_parent()?
                || self.allowed_uid != mapped_parent_uid()?
            {
                return Err(BackendError);
            }
        } else {
            require_host_controller()?;
            trusted_directory(&self.state)?;
            trusted_directory(&self.cgroup_parent)?;
        }
        Ok(())
    }

    fn capture_associated_scope(
        &self,
        spec: &RouteSpec,
        allow_releasing: bool,
    ) -> Result<(ProvisionRecord, HostScope, PathBuf), BackendError> {
        self.verify_context()?;
        validate_key(spec.key)?;
        if spec.owner.peer.uid != self.allowed_uid || spec.owner.boot_id != self.boot {
            return Err(BackendError);
        }
        let record = self.provision_ledger.find(spec.key)?.ok_or(BackendError)?;
        if record.phase != ProvisionPhase::RouteAssociated
            && !(allow_releasing && record.phase == ProvisionPhase::Releasing)
        {
            return Err(BackendError);
        }
        let scope = HostScope::capture_at(
            &self.state,
            &self.cgroup_parent,
            *spec,
            record,
            self.fixture,
        )?;
        let path = scope_path(&self.cgroup_parent, spec.key);
        Ok((record, scope, path))
    }

    fn resolve_binding_for_block(
        &self,
        spec: &RouteSpec,
        net: &PinnedNetwork,
    ) -> Result<RouteBinding, BackendError> {
        if let Some(runtime) = self.active_slots.get(&spec.key) {
            if runtime.binding.spec != *spec {
                return Err(BackendError);
            }
            verify_egress_interface(
                net,
                &runtime.binding.plan.egress_ifname,
                Some(runtime.binding.egress_ifindex),
            )?;
            return Ok(runtime.binding.clone());
        }
        if let Some(persisted) = load_route_binding(&self.state, spec.key)? {
            if persisted.spec != *spec {
                return Err(BackendError);
            }
            verify_egress_interface(
                net,
                &persisted.plan.egress_ifname,
                Some(persisted.egress_ifindex),
            )?;
            return Ok(persisted);
        }
        let Some((pending_spec, plan)) = &self.pending else {
            return Err(BackendError);
        };
        if pending_spec != spec {
            return Err(BackendError);
        }
        plan.validate()?;
        let ifindex = verify_egress_interface(net, &plan.egress_ifname, None)?;
        Ok(RouteBinding {
            version: 1,
            spec: *spec,
            identity: AnchoredRouteIdentity::derive(spec),
            plan: plan.clone(),
            egress_ifindex: ifindex,
        })
    }

    fn load_runtime(&self, spec: &RouteSpec) -> Result<(&SlotRuntime, HostScope), BackendError> {
        let runtime = self.active_slots.get(&spec.key).ok_or(BackendError)?;
        if runtime.binding.spec != *spec {
            return Err(BackendError);
        }
        let scope = HostScope::capture_at(
            &self.state,
            &self.cgroup_parent,
            *spec,
            runtime.record,
            self.fixture,
        )?;
        Ok((runtime, scope))
    }

    pub(crate) fn verify_active_slot(&self, spec: &RouteSpec) -> Result<PathBuf, BackendError> {
        let (scope, path) = self.open_active_scope(spec)?;
        scope.verify()?;
        Ok(path)
    }

    pub(crate) fn open_active_scope(
        &self,
        spec: &RouteSpec,
    ) -> Result<(HostScope, PathBuf), BackendError> {
        self.verify_context()?;
        let (runtime, scope) = self.load_runtime(spec)?;
        let rel_cgroup = relative_cgroup_path(&runtime.scope_path)?;
        verify_egress_interface(
            &scope.network,
            &runtime.binding.plan.egress_ifname,
            Some(runtime.binding.egress_ifindex),
        )?;
        let nft_state = inspect_nft_state(
            &scope.network,
            &runtime.binding.identity,
            &runtime.binding.plan,
            &rel_cgroup,
        )?;
        if nft_state.inet_handle.is_none()
            || nft_state.inet_mode != Some(InetMode::Active)
            || nft_state.ip_handle.is_some() != runtime.binding.plan.ipv4.is_some()
            || nft_state.ip6_handle.is_some() != runtime.binding.plan.ipv6.is_some()
        {
            return Err(BackendError);
        }
        let ip_state = inspect_ip_state(
            &scope.network,
            &runtime.binding.identity,
            &runtime.binding.plan,
        )?;
        if runtime.binding.plan.ipv4.is_some() != ip_state.v4.is_complete()
            || runtime.binding.plan.ipv6.is_some() != ip_state.v6.is_complete()
        {
            return Err(BackendError);
        }
        let scope_dir = runtime.scope_path.clone();
        Ok((scope, scope_dir))
    }

    /// Re-verify the active scope, exact nft tables, and ip routes/rules, then
    /// read the kernel packet counter on the generation-bound marked `egress` accept rule.
    pub(crate) fn read_active_egress_packets(&self, spec: &RouteSpec) -> Result<u64, BackendError> {
        let (scope, _) = self.open_active_scope(spec)?;
        scope.verify()?;
        let runtime = self.active_slots.get(&spec.key).ok_or(BackendError)?;
        let table = &runtime.binding.identity.table_name;
        let doc = scope.network.nft_json(&["list", "table", "inet", table])?;
        let entries = doc
            .get("nftables")
            .and_then(Value::as_array)
            .ok_or(BackendError)?;
        let mut egress_packets = None;
        for entry in entries {
            let Some(rule) = entry.get("rule") else {
                continue;
            };
            if rule.get("chain").and_then(Value::as_str) != Some("egress") {
                continue;
            }
            let Some(expr) = rule.get("expr").and_then(Value::as_array) else {
                continue;
            };
            let is_marked = expr.iter().any(|item| {
                item.get("match")
                    .and_then(|m| m.get("left"))
                    .and_then(|l| l.get("meta"))
                    .and_then(|m| m.get("key"))
                    .and_then(Value::as_str)
                    == Some("mark")
            });
            let is_accept = expr.iter().any(|item| item.get("accept").is_some());
            if is_marked && is_accept {
                for item in expr {
                    if let Some(packets) = item
                        .get("counter")
                        .and_then(|c| c.get("packets"))
                        .and_then(Value::as_u64)
                    {
                        egress_packets = Some(packets);
                        break;
                    }
                }
            }
        }
        egress_packets.ok_or(BackendError)
    }
}

impl RouteBackend for AnchoredRouteBackend {
    fn block(&mut self, spec: &RouteSpec) -> Result<(), BackendError> {
        let (record, scope, scope_dir) = self.capture_associated_scope(spec, false)?;
        let binding = self.resolve_binding_for_block(spec, &scope.network)?;
        let rel_cgroup = relative_cgroup_path(&scope_dir)?;
        let prov_marker = provision_marker(record);

        // Read-only collision / ownership preflight BEFORE writing any durable or kernel state.
        let nft_state = inspect_nft_state(
            &scope.network,
            &binding.identity,
            &binding.plan,
            &rel_cgroup,
        )?;
        if nft_state.inet_handle.is_none() {
            if nft_state.ip_handle.is_some() || nft_state.ip6_handle.is_some() {
                return Err(BackendError);
            }
            let ip_state = inspect_ip_state(&scope.network, &binding.identity, &binding.plan)?;
            if ip_state.has_any() {
                return Err(BackendError);
            }
        }

        // Write-ahead durability: persist binding before creating any `rp_route` nft table.
        if let Some(existing) = load_route_binding(&self.state, spec.key)? {
            if existing != binding {
                return Err(BackendError);
            }
        } else {
            save_route_binding(&self.state, &binding)?;
        }

        scope.network.quarantine(&prov_marker)?;

        let table_name = &binding.identity.table_name;
        let marker = &binding.identity.marker;
        let script = if nft_state.inet_handle.is_none() {
            format!(
                "create table inet {table_name} {{ comment \"{marker}\"; }}\n\
                 add chain inet {table_name} input {{ type filter hook input priority 0; policy drop; }}\n\
                 add chain inet {table_name} output {{ type filter hook output priority 0; policy drop; }}\n\
                 add chain inet {table_name} forward {{ type filter hook forward priority 0; policy drop; }}\n\
                 add chain inet {table_name} egress {{ type filter hook postrouting priority 0; policy drop; }}\n"
            )
        } else {
            format!(
                "flush chain inet {table_name} input\n\
                 flush chain inet {table_name} output\n\
                 flush chain inet {table_name} forward\n\
                 flush chain inet {table_name} egress\n"
            )
        };
        run_nft_batch(&scope.network, &script)?;

        let verified = inspect_nft_state(
            &scope.network,
            &binding.identity,
            &binding.plan,
            &rel_cgroup,
        )?;
        if verified.inet_handle.is_none() || verified.inet_mode != Some(InetMode::Blocked) {
            return Err(BackendError);
        }
        if scope.network.verified_guard_handle(&prov_marker)?.is_none() {
            return Err(BackendError);
        }
        scope.verify()?;
        self.active_slots.insert(
            spec.key,
            SlotRuntime {
                binding,
                record,
                scope_path: scope_dir,
            },
        );
        Ok(())
    }

    fn install(&mut self, spec: &RouteSpec) -> Result<(), BackendError> {
        let (runtime, scope) = self.load_runtime(spec)?;
        let binding = load_route_binding(&self.state, spec.key)?.ok_or(BackendError)?;
        if binding != runtime.binding {
            return Err(BackendError);
        }
        let rel_cgroup = relative_cgroup_path(&runtime.scope_path)?;
        let prov_marker = provision_marker(runtime.record);
        if scope.network.verified_guard_handle(&prov_marker)?.is_none() {
            return Err(BackendError);
        }
        let nft_state = inspect_nft_state(
            &scope.network,
            &binding.identity,
            &binding.plan,
            &rel_cgroup,
        )?;
        if nft_state.inet_handle.is_none()
            || nft_state.inet_mode != Some(InetMode::Blocked)
            || nft_state.ip_handle.is_some()
            || nft_state.ip6_handle.is_some()
        {
            return Err(BackendError);
        }
        verify_egress_interface(
            &scope.network,
            &binding.plan.egress_ifname,
            Some(binding.egress_ifindex),
        )?;

        // Full read-only iproute2 collision preflight across BOTH families before any mutation.
        let before = inspect_ip_state(&scope.network, &binding.identity, &binding.plan)?;
        if before.has_any() {
            return Err(BackendError);
        }

        if let Some(target) = &binding.plan.ipv4 {
            install_family_routes(
                &scope.network,
                "-4",
                &binding.identity,
                &binding.plan.egress_ifname,
                &target.ip_dst_arg(),
                target.gateway.map(|ip| ip.to_string()),
                target.source.map(|ip| ip.to_string()),
            )?;
        }
        if let Some(target) = &binding.plan.ipv6 {
            install_family_routes(
                &scope.network,
                "-6",
                &binding.identity,
                &binding.plan.egress_ifname,
                &target.ip_dst_arg(),
                target.gateway.map(|ip| ip.to_string()),
                target.source.map(|ip| ip.to_string()),
            )?;
        }

        let after = inspect_ip_state(&scope.network, &binding.identity, &binding.plan)?;
        if binding.plan.ipv4.is_some() != after.v4.is_complete()
            || binding.plan.ipv6.is_some() != after.v6.is_complete()
        {
            return Err(BackendError);
        }
        scope.verify()?;
        Ok(())
    }

    fn activate(&mut self, spec: &RouteSpec) -> Result<(), BackendError> {
        let (runtime, scope) = self.load_runtime(spec)?;
        let binding = load_route_binding(&self.state, spec.key)?.ok_or(BackendError)?;
        if binding != runtime.binding {
            return Err(BackendError);
        }
        let rel_cgroup = relative_cgroup_path(&runtime.scope_path)?;
        let prov_marker = provision_marker(runtime.record);
        let prov_handle = scope
            .network
            .verified_guard_handle(&prov_marker)?
            .ok_or(BackendError)?;
        verify_egress_interface(
            &scope.network,
            &binding.plan.egress_ifname,
            Some(binding.egress_ifindex),
        )?;

        let ip_state = inspect_ip_state(&scope.network, &binding.identity, &binding.plan)?;
        if binding.plan.ipv4.is_some() != ip_state.v4.is_complete()
            || binding.plan.ipv6.is_some() != ip_state.v6.is_complete()
        {
            return Err(BackendError);
        }
        let nft_state = inspect_nft_state(
            &scope.network,
            &binding.identity,
            &binding.plan,
            &rel_cgroup,
        )?;
        if nft_state.inet_handle.is_none()
            || nft_state.inet_mode != Some(InetMode::Blocked)
            || nft_state.ip_handle.is_some()
            || nft_state.ip6_handle.is_some()
        {
            return Err(BackendError);
        }

        let level = rel_cgroup.split('/').count();
        let table_name = &binding.identity.table_name;
        let marker = &binding.identity.marker;
        let mark_hex = binding.identity.fwmark_hex();
        let ifname = &binding.plan.egress_ifname;
        let mut script = String::new();

        if binding.plan.ipv4.is_some() {
            script.push_str(&format!(
                "create table ip {table_name} {{ comment \"{marker}\"; }}\n\
                 add chain ip {table_name} output {{ type route hook output priority {ROUTE_PRIO_MANGLE}; policy accept; }}\n\
                 add rule ip {table_name} output socket cgroupv2 level {level} \"{rel_cgroup}\" counter meta mark set {mark_hex}\n"
            ));
        }
        if binding.plan.ipv6.is_some() {
            script.push_str(&format!(
                "create table ip6 {table_name} {{ comment \"{marker}\"; }}\n\
                 add chain ip6 {table_name} output {{ type route hook output priority {ROUTE_PRIO_MANGLE}; policy accept; }}\n\
                 add rule ip6 {table_name} output oifname \"{ifname}\" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} counter return\n\
                 add rule ip6 {table_name} output socket cgroupv2 level {level} \"{rel_cgroup}\" counter meta mark set {mark_hex}\n"
            ));
        }

        script.push_str(&format!(
            "add rule inet {table_name} input iifname \"{ifname}\" ct state established,related counter accept\n"
        ));
        if binding.plan.ipv6.is_some() {
            script.push_str(&format!(
                "add rule inet {table_name} input iifname \"{ifname}\" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} counter accept\n"
            ));
        }
        // In NF_INET_LOCAL_OUT, nft evaluates pre-reroute `oifname`; enforce `oifname` strictly at `egress` (postrouting).
        script.push_str(&format!(
            "add rule inet {table_name} output socket cgroupv2 level {level} \"{rel_cgroup}\" meta mark {mark_hex} counter accept\n"
        ));
        if binding.plan.ipv6.is_some() {
            script.push_str(&format!(
                "add rule inet {table_name} output oifname \"{ifname}\" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} counter accept\n"
            ));
        }
        script.push_str(&format!(
            "add rule inet {table_name} egress meta mark {mark_hex} oifname \"{ifname}\" counter accept\n"
        ));
        if binding.plan.ipv6.is_some() {
            script.push_str(&format!(
                "add rule inet {table_name} egress oifname \"{ifname}\" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} counter accept\n"
            ));
        }
        // Single atomic transaction: drop the inert recovery lock at the exact commit that activates egress rules.
        script.push_str(&format!("delete table inet handle {prov_handle}\n"));

        run_nft_batch(&scope.network, &script)?;

        let after = inspect_nft_state(
            &scope.network,
            &binding.identity,
            &binding.plan,
            &rel_cgroup,
        )?;
        if after.inet_handle.is_none()
            || after.inet_mode != Some(InetMode::Active)
            || after.ip_handle.is_some() != binding.plan.ipv4.is_some()
            || after.ip6_handle.is_some() != binding.plan.ipv6.is_some()
            || scope.network.verified_guard_handle(&prov_marker)?.is_some()
        {
            return Err(BackendError);
        }
        scope.verify()?;
        Ok(())
    }

    fn remove_route(&mut self, spec: &RouteSpec) -> Result<(), BackendError> {
        let (runtime, scope) = self.load_runtime(spec)?;
        let binding = load_route_binding(&self.state, spec.key)?.ok_or(BackendError)?;
        if binding != runtime.binding {
            return Err(BackendError);
        }
        let rel_cgroup = relative_cgroup_path(&runtime.scope_path)?;
        let prov_marker = provision_marker(runtime.record);
        if scope.network.verified_guard_handle(&prov_marker)?.is_none() {
            return Err(BackendError);
        }

        let nft_state = inspect_nft_state(
            &scope.network,
            &binding.identity,
            &binding.plan,
            &rel_cgroup,
        )?;
        if nft_state.inet_handle.is_none() || nft_state.inet_mode != Some(InetMode::Blocked) {
            return Err(BackendError);
        }
        let ip_state = inspect_ip_state(&scope.network, &binding.identity, &binding.plan)?;

        let mut nft_del = String::new();
        if let Some(handle) = nft_state.ip_handle {
            nft_del.push_str(&format!("delete table ip handle {handle}\n"));
        }
        if let Some(handle) = nft_state.ip6_handle {
            nft_del.push_str(&format!("delete table ip6 handle {handle}\n"));
        }
        if !nft_del.is_empty() {
            run_nft_batch(&scope.network, &nft_del)?;
        }

        withdraw_ip_state(&scope.network, &binding.identity, &binding.plan, ip_state)?;

        let after_nft = inspect_nft_state(
            &scope.network,
            &binding.identity,
            &binding.plan,
            &rel_cgroup,
        )?;
        let after_ip = inspect_ip_state(&scope.network, &binding.identity, &binding.plan)?;
        if after_nft.inet_mode != Some(InetMode::Blocked)
            || after_nft.ip_handle.is_some()
            || after_nft.ip6_handle.is_some()
            || after_ip.has_any()
            || scope.network.verified_guard_handle(&prov_marker)?.is_none()
        {
            return Err(BackendError);
        }
        scope.verify()?;
        Ok(())
    }

    fn release_block_if_empty(&mut self, spec: &RouteSpec) -> Result<(), BackendError> {
        let (runtime, scope) = self.load_runtime(spec)?;
        let binding = load_route_binding(&self.state, spec.key)?.ok_or(BackendError)?;
        if binding != runtime.binding {
            return Err(BackendError);
        }
        if !scope_empty(&runtime.scope_path)? {
            return Err(BackendError);
        }
        let rel_cgroup = relative_cgroup_path(&runtime.scope_path)?;
        let prov_marker = provision_marker(runtime.record);
        if scope.network.verified_guard_handle(&prov_marker)?.is_none() {
            return Err(BackendError);
        }
        let nft_state = inspect_nft_state(
            &scope.network,
            &binding.identity,
            &binding.plan,
            &rel_cgroup,
        )?;
        let inet_handle = nft_state.inet_handle.ok_or(BackendError)?;
        if nft_state.inet_mode != Some(InetMode::Blocked)
            || nft_state.ip_handle.is_some()
            || nft_state.ip6_handle.is_some()
        {
            return Err(BackendError);
        }
        if inspect_ip_state(&scope.network, &binding.identity, &binding.plan)?.has_any() {
            return Err(BackendError);
        }
        let route_recover_handle = scope
            .network
            .verified_guard_handle(&binding.identity.marker)?;

        let mut nft_del = format!("delete table inet handle {inet_handle}\n");
        if let Some(handle) = route_recover_handle {
            nft_del.push_str(&format!("delete table inet handle {handle}\n"));
        }
        run_nft_batch(&scope.network, &nft_del)?;

        if !scope_empty(&runtime.scope_path)?
            || scope.network.verified_guard_handle(&prov_marker)?.is_none()
            || inspect_nft_state(
                &scope.network,
                &binding.identity,
                &binding.plan,
                &rel_cgroup,
            )?
            .has_any_owned_table()
        {
            return Err(BackendError);
        }
        scope.verify()?;
        remove_route_binding(&self.state, spec.key)?;
        self.active_slots.remove(&spec.key);
        self.reconciled_keys.remove(&spec.key);
        Ok(())
    }

    fn reconcile_after_restart(
        &mut self,
        spec: &RouteSpec,
    ) -> Result<RecoveryOutcome, BackendError> {
        self.verify_context()?;
        validate_key(spec.key)?;
        if spec.owner.peer.uid != self.allowed_uid || spec.owner.boot_id == [0; 16] {
            return Err(BackendError);
        }
        if spec.owner.boot_id != self.boot {
            if self
                .provision_ledger
                .find(spec.key)?
                .is_some_and(|record| record.boot_id == self.boot)
            {
                return Err(BackendError);
            }
            if let Some(binding) = load_route_binding(&self.state, spec.key)? {
                if binding.spec != *spec || binding.spec.owner.boot_id == self.boot {
                    return Err(BackendError);
                }
                remove_route_binding(&self.state, spec.key)?;
            }
            return Ok(RecoveryOutcome::Released);
        }

        let (record, scope, scope_dir) = self.capture_associated_scope(spec, true)?;
        let id = AnchoredRouteIdentity::derive(spec);
        let prov_marker = provision_marker(record);

        let Some(binding) = load_route_binding(&self.state, spec.key)? else {
            // No valid binding file: any route/rule/table matching derived IDs is untrusted -> fail closed.
            if any_nft_table_named(&scope.network, &id.table_name)?
                || any_ip_state_for_identity(&scope.network, &id)?
            {
                return Err(BackendError);
            }
            scope.network.quarantine(&prov_marker)?;
            let _ = scope.network.verified_guard_handle(&id.marker)?;
            if !scope_empty(&scope_dir)? {
                return Err(BackendError);
            }
            if let Some(route_recover_handle) = scope.network.verified_guard_handle(&id.marker)? {
                run_nft_batch(
                    &scope.network,
                    &format!("delete table inet handle {route_recover_handle}\n"),
                )?;
            }
            scope.verify()?;
            self.same_boot_released_keys.insert(spec.key);
            return Ok(RecoveryOutcome::Released);
        };

        if binding.spec != *spec
            || binding.identity != id
            || binding.spec.owner.boot_id != self.boot
        {
            return Err(BackendError);
        }
        let rel_cgroup = relative_cgroup_path(&scope_dir)?;

        // Phase 1: strictly read-only inspection across guard tables, route nft tables, and iproute2.
        let _ = scope.network.verified_guard_handle(&prov_marker)?;
        let route_recover_handle = scope.network.verified_guard_handle(&id.marker)?;
        let nft_state = inspect_nft_state(&scope.network, &id, &binding.plan, &rel_cgroup)?;
        let ip_state = inspect_ip_state(&scope.network, &id, &binding.plan)?;

        // Critical invariant: NEVER infer ownership or delete routes/rules by numeric IDs alone.
        if ip_state.has_any() && !nft_state.has_any_owned_table() {
            return Err(BackendError);
        }

        let populated = !scope_empty(&scope_dir)?;
        if !nft_state.has_any_owned_table() && !ip_state.has_any() {
            scope.network.quarantine(&prov_marker)?;
            if !populated {
                if let Some(handle) = route_recover_handle {
                    run_nft_batch(
                        &scope.network,
                        &format!("delete table inet handle {handle}\n"),
                    )?;
                }
                scope.verify()?;
                remove_route_binding(&self.state, spec.key)?;
                self.same_boot_released_keys.insert(spec.key);
                return Ok(RecoveryOutcome::Released);
            }
            let table_name = &id.table_name;
            let marker = &id.marker;
            let script = format!(
                "create table inet {table_name} {{ comment \"{marker}\"; }}\n\
                 add chain inet {table_name} input {{ type filter hook input priority 0; policy drop; }}\n\
                 add chain inet {table_name} output {{ type filter hook output priority 0; policy drop; }}\n\
                 add chain inet {table_name} forward {{ type filter hook forward priority 0; policy drop; }}\n\
                 add chain inet {table_name} egress {{ type filter hook postrouting priority 0; policy drop; }}\n"
            );
            run_nft_batch(&scope.network, &script)?;
            let after_nft = inspect_nft_state(&scope.network, &id, &binding.plan, &rel_cgroup)?;
            if after_nft.inet_mode != Some(InetMode::Blocked) {
                return Err(BackendError);
            }
            scope.verify()?;
            self.active_slots.insert(
                spec.key,
                SlotRuntime {
                    binding,
                    record,
                    scope_path: scope_dir,
                },
            );
            self.reconciled_keys.insert(spec.key);
            return Ok(RecoveryOutcome::Blocked);
        }

        // Phase 2: re-establish inert deny-only quarantine BEFORE deleting any active rule or route.
        scope.network.quarantine(&prov_marker)?;
        let table_name = &id.table_name;
        let marker = &id.marker;
        let mut nft_script = if nft_state.inet_handle.is_none() {
            format!(
                "create table inet {table_name} {{ comment \"{marker}\"; }}\n\
                 add chain inet {table_name} input {{ type filter hook input priority 0; policy drop; }}\n\
                 add chain inet {table_name} output {{ type filter hook output priority 0; policy drop; }}\n\
                 add chain inet {table_name} forward {{ type filter hook forward priority 0; policy drop; }}\n\
                 add chain inet {table_name} egress {{ type filter hook postrouting priority 0; policy drop; }}\n"
            )
        } else {
            format!(
                "flush chain inet {table_name} input\n\
                 flush chain inet {table_name} output\n\
                 flush chain inet {table_name} forward\n\
                 flush chain inet {table_name} egress\n"
            )
        };
        if let Some(handle) = nft_state.ip_handle {
            nft_script.push_str(&format!("delete table ip handle {handle}\n"));
        }
        if let Some(handle) = nft_state.ip6_handle {
            nft_script.push_str(&format!("delete table ip6 handle {handle}\n"));
        }
        run_nft_batch(&scope.network, &nft_script)?;

        withdraw_ip_state(&scope.network, &id, &binding.plan, ip_state)?;

        let after_nft = inspect_nft_state(&scope.network, &id, &binding.plan, &rel_cgroup)?;
        let after_ip = inspect_ip_state(&scope.network, &id, &binding.plan)?;
        if after_nft.inet_mode != Some(InetMode::Blocked)
            || after_nft.ip_handle.is_some()
            || after_nft.ip6_handle.is_some()
            || after_ip.has_any()
            || scope.network.verified_guard_handle(&prov_marker)?.is_none()
        {
            return Err(BackendError);
        }
        scope.verify()?;
        self.active_slots.insert(
            spec.key,
            SlotRuntime {
                binding,
                record,
                scope_path: scope_dir,
            },
        );
        self.reconciled_keys.insert(spec.key);
        Ok(RecoveryOutcome::Blocked)
    }

    fn finish_restart_reconciliation(&mut self) -> Result<(), BackendError> {
        self.verify_context()?;
        for record in self.provision_ledger.records()? {
            if matches!(
                record.phase,
                ProvisionPhase::Released | ProvisionPhase::PriorBootRetired
            ) {
                continue;
            }
            if record.boot_id != self.boot || record.phase != ProvisionPhase::RouteAssociated {
                return Err(BackendError);
            }
            if self.reconciled_keys.contains(&record.key)
                || self.same_boot_released_keys.contains(&record.key)
            {
                continue;
            }
            let Some((pending_spec, pending_plan)) = &self.pending else {
                return Err(BackendError);
            };
            if pending_spec.key != record.key
                || record.associated_route_spec() != Some(*pending_spec)
            {
                return Err(BackendError);
            }
            let (_, scope, scope_dir) = self.capture_associated_scope(pending_spec, false)?;
            let prov_marker = provision_marker(record);
            if scope.network.verified_guard_handle(&prov_marker)?.is_none() {
                return Err(BackendError);
            }
            let id = AnchoredRouteIdentity::derive(pending_spec);
            let rel_cgroup = relative_cgroup_path(&scope_dir)?;
            if load_route_binding(&self.state, record.key)?.is_some()
                || inspect_nft_state(&scope.network, &id, pending_plan, &rel_cgroup)?
                    .has_any_owned_table()
                || inspect_ip_state(&scope.network, &id, pending_plan)?.has_any()
            {
                return Err(BackendError);
            }
            verify_egress_interface(&scope.network, &pending_plan.egress_ifname, None)?;
        }
        Ok(())
    }
}

// --- Persistence helpers ---

fn binding_checksum(binding: &RouteBinding) -> Result<String, BackendError> {
    let bytes = serde_json::to_vec(binding).map_err(|_| BackendError)?;
    Ok(hex::encode(digest(&SHA256, &bytes).as_ref()))
}

fn binding_path(state: &Path, key: RouteKey) -> Result<PathBuf, BackendError> {
    validate_key(key)?;
    Ok(state
        .join(BINDING_DIR)
        .join(format!("{}-{}.json", key.slot, key.generation)))
}

fn ensure_bindings_dir(state: &Path) -> Result<PathBuf, BackendError> {
    private_directory(state)?;
    let dir = state.join(BINDING_DIR);
    match fs::create_dir(&dir) {
        Ok(()) => {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|_| BackendError)?;
            File::open(state)
                .and_then(|f| f.sync_all())
                .map_err(|_| BackendError)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(BackendError),
    }
    private_directory(&dir)?;
    Ok(dir)
}

fn safe_binding_metadata(meta: &fs::Metadata, uid: u32) -> bool {
    meta.is_file()
        && meta.nlink() == 1
        && meta.uid() == uid
        && meta.mode() & 0o7777 == 0o600
        && meta.len() <= BINDING_LIMIT
}

pub(crate) fn save_route_binding(state: &Path, binding: &RouteBinding) -> Result<(), BackendError> {
    if binding.version != 1
        || binding.egress_ifindex == 0
        || binding.spec.owner.boot_id == [0; 16]
        || binding.spec.owner.peer.uid == 0
        || binding.spec.owner.peer.uid == u32::MAX
    {
        return Err(BackendError);
    }
    binding.plan.validate()?;
    if binding.identity != AnchoredRouteIdentity::derive(&binding.spec) {
        return Err(BackendError);
    }
    let dir = ensure_bindings_dir(state)?;
    let path = binding_path(state, binding.spec.key)?;
    let uid = rustix::process::geteuid().as_raw();
    match fs::symlink_metadata(&path) {
        Ok(meta) if !safe_binding_metadata(&meta, uid) => return Err(BackendError),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(BackendError),
    }
    let payload = serde_json::to_vec(&RouteBindingEnvelope {
        binding: binding.clone(),
        checksum: binding_checksum(binding)?,
    })
    .map_err(|_| BackendError)?;
    if payload.len() as u64 > BINDING_LIMIT {
        return Err(BackendError);
    }
    let mut tmp = tempfile::NamedTempFile::new_in(&dir).map_err(|_| BackendError)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| BackendError)?;
    tmp.write_all(&payload).map_err(|_| BackendError)?;
    tmp.as_file().sync_all().map_err(|_| BackendError)?;
    tmp.persist(&path).map_err(|_| BackendError)?;
    File::open(&dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| BackendError)?;
    Ok(())
}

pub(crate) fn load_route_binding(
    state: &Path,
    key: RouteKey,
) -> Result<Option<RouteBinding>, BackendError> {
    private_directory(state)?;
    let dir = state.join(BINDING_DIR);
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(BackendError),
        Ok(_) => private_directory(&dir)?,
    }
    let path = binding_path(state, key)?;
    let meta = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(BackendError),
        Ok(m) => m,
    };
    let uid = rustix::process::geteuid().as_raw();
    if !safe_binding_metadata(&meta, uid) {
        return Err(BackendError);
    }
    let fd = open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| BackendError)?;
    let file = File::from(fd);
    let opened = file.metadata().map_err(|_| BackendError)?;
    if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err(BackendError);
    }
    let mut bytes = Vec::new();
    file.take(BINDING_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| BackendError)?;
    if bytes.len() as u64 > BINDING_LIMIT {
        return Err(BackendError);
    }
    let env: RouteBindingEnvelope = serde_json::from_slice(&bytes).map_err(|_| BackendError)?;
    let b = env.binding;
    if b.version != 1
        || b.spec.key != key
        || b.egress_ifindex == 0
        || b.spec.owner.boot_id == [0; 16]
        || b.spec.owner.peer.uid == 0
        || b.spec.owner.peer.uid == u32::MAX
        || b.identity != AnchoredRouteIdentity::derive(&b.spec)
        || env.checksum != binding_checksum(&b)?
    {
        return Err(BackendError);
    }
    b.plan.validate()?;
    Ok(Some(b))
}

fn remove_route_binding(state: &Path, key: RouteKey) -> Result<(), BackendError> {
    private_directory(state)?;
    let dir = state.join(BINDING_DIR);
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(BackendError),
        Ok(_) => private_directory(&dir)?,
    }
    let path = binding_path(state, key)?;
    let uid = rustix::process::geteuid().as_raw();
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(BackendError),
        Ok(m) => {
            if !safe_binding_metadata(&m, uid) {
                return Err(BackendError);
            }
        }
    }
    fs::remove_file(&path).map_err(|_| BackendError)?;
    File::open(&dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| BackendError)?;
    Ok(())
}

// --- Kernel observation & command helpers ---

fn relative_cgroup_path(scope_dir: &Path) -> Result<String, BackendError> {
    let rel = scope_dir
        .strip_prefix("/sys/fs/cgroup")
        .map_err(|_| BackendError)?
        .to_str()
        .ok_or(BackendError)?;
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || !rel
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-@.".contains(&b))
        || rel
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(BackendError);
    }
    Ok(rel.to_owned())
}

fn run_nft_batch(net: &PinnedNetwork, script: &str) -> Result<(), BackendError> {
    if !net
        .command("/usr/bin/nft", &["-f", "-"], Some(script))?
        .status
        .success()
    {
        return Err(BackendError);
    }
    Ok(())
}

fn run_ip(net: &PinnedNetwork, args: &[&str]) -> Result<(), BackendError> {
    let out = net.command("/usr/bin/ip", args, None)?;
    if !out.status.success() {
        return Err(BackendError);
    }
    Ok(())
}

fn run_ip_json(net: &PinnedNetwork, args: &[&str]) -> Result<Value, BackendError> {
    let mut full = vec!["-N", "-j"];
    full.extend_from_slice(args);
    let out = net.command("/usr/bin/ip", &full, None)?;
    if !out.status.success() {
        return Err(BackendError);
    }
    serde_json::from_slice(&out.stdout).map_err(|_| BackendError)
}

fn run_ip_link_json(net: &PinnedNetwork, ifname: &str) -> Result<Value, BackendError> {
    let out = net.command("/usr/bin/ip", &["-j", "link", "show", "dev", ifname], None)?;
    if !out.status.success() {
        return Err(BackendError);
    }
    serde_json::from_slice(&out.stdout).map_err(|_| BackendError)
}

fn verify_egress_interface(
    net: &PinnedNetwork,
    ifname: &str,
    expected_ifindex: Option<u64>,
) -> Result<u64, BackendError> {
    let json = run_ip_link_json(net, ifname)?;
    parse_egress_interface_json(&json, ifname, expected_ifindex)
}

fn parse_egress_interface_json(
    json: &Value,
    ifname: &str,
    expected_ifindex: Option<u64>,
) -> Result<u64, BackendError> {
    let items = json.as_array().ok_or(BackendError)?;
    if items.len() != 1 {
        return Err(BackendError);
    }
    let item = items[0].as_object().ok_or(BackendError)?;
    if item.get("ifname").and_then(|v| v.as_str()) != Some(ifname) || ifname == "lo" {
        return Err(BackendError);
    }
    let link_type = item.get("link_type").and_then(|v| v.as_str());
    if link_type == Some("loopback") || link_type == Some("[772]") {
        return Err(BackendError);
    }
    let flags = item
        .get("flags")
        .and_then(|v| v.as_array())
        .ok_or(BackendError)?;
    if !flags.iter().any(|f| f.as_str() == Some("UP")) {
        return Err(BackendError);
    }
    let ifindex = item
        .get("ifindex")
        .and_then(|v| v.as_u64())
        .ok_or(BackendError)?;
    if ifindex == 0 || expected_ifindex.is_some_and(|exp| exp != ifindex) {
        return Err(BackendError);
    }
    Ok(ifindex)
}

fn any_nft_table_named(net: &PinnedNetwork, table_name: &str) -> Result<bool, BackendError> {
    let list = net.nft_json(&["list", "tables"])?;
    let entries = list["nftables"].as_array().ok_or(BackendError)?;
    for entry in entries {
        if entry.get("metainfo").is_some() {
            continue;
        }
        let table = entry.get("table").ok_or(BackendError)?;
        if table["name"].as_str() == Some(table_name) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn inspect_nft_state(
    net: &PinnedNetwork,
    identity: &AnchoredRouteIdentity,
    plan: &SelectedProviderPlan,
    rel_cgroup: &str,
) -> Result<NftRouteState, BackendError> {
    let tables = net.nft_json(&["list", "tables"])?;
    let entries = tables["nftables"].as_array().ok_or(BackendError)?;

    let mut present = BTreeSet::new();
    for entry in entries {
        if entry.get("metainfo").is_some() {
            continue;
        }
        let table = entry.get("table").ok_or(BackendError)?;
        let family = table["family"].as_str().ok_or(BackendError)?;
        let name = table["name"].as_str().ok_or(BackendError)?;
        if name == identity.table_name {
            let allowed_family = family == "inet"
                || (family == "ip" && plan.ipv4.is_some())
                || (family == "ip6" && plan.ipv6.is_some());
            if !allowed_family || !present.insert(family.to_owned()) {
                return Err(BackendError);
            }
        }
    }

    let mut state = NftRouteState {
        inet_handle: None,
        inet_mode: None,
        ip_handle: None,
        ip6_handle: None,
    };

    if present.contains("inet") {
        let snap = net.nft_json(&["list", "table", "inet", &identity.table_name])?;
        let (handle, mode) = validate_inet_route_table(&snap, identity, plan, rel_cgroup)?;
        state.inet_handle = Some(handle);
        state.inet_mode = Some(mode);
    }
    if present.contains("ip") {
        let snap = net.nft_json(&["list", "table", "ip", &identity.table_name])?;
        state.ip_handle = Some(validate_mangle_route_table(
            &snap,
            "ip",
            identity,
            &plan.egress_ifname,
            rel_cgroup,
        )?);
    }
    if present.contains("ip6") {
        let snap = net.nft_json(&["list", "table", "ip6", &identity.table_name])?;
        state.ip6_handle = Some(validate_mangle_route_table(
            &snap,
            "ip6",
            identity,
            &plan.egress_ifname,
            rel_cgroup,
        )?);
    }
    Ok(state)
}

fn validate_mangle_route_table(
    snapshot: &Value,
    expected_family: &str,
    identity: &AnchoredRouteIdentity,
    egress_ifname: &str,
    rel_cgroup: &str,
) -> Result<u64, BackendError> {
    let entries = snapshot["nftables"].as_array().ok_or(BackendError)?;
    let mut table_handle = None;
    let mut chain_seen = false;
    let mut rules: Vec<&Vec<Value>> = Vec::new();

    for entry in entries {
        let obj = entry.as_object().ok_or(BackendError)?;
        if obj.len() != 1 {
            return Err(BackendError);
        }
        if entry.get("metainfo").is_some() {
            continue;
        }
        if let Some(table) = entry.get("table") {
            let handle = table["handle"].as_u64().ok_or(BackendError)?;
            if table_handle.is_some()
                || table["family"] != expected_family
                || table["name"] != identity.table_name
                || table["comment"] != identity.marker
                || table
                    .as_object()
                    .ok_or(BackendError)?
                    .keys()
                    .any(|k| !["family", "name", "handle", "comment"].contains(&k.as_str()))
            {
                return Err(BackendError);
            }
            table_handle = Some(handle);
        } else if let Some(chain) = entry.get("chain") {
            if chain_seen
                || chain["family"] != expected_family
                || chain["table"] != identity.table_name
                || chain["name"] != "output"
                || chain["type"] != "route"
                || chain["hook"] != "output"
                || chain["prio"] != ROUTE_PRIO_MANGLE
                || chain["policy"] != "accept"
                || chain["handle"].as_u64().is_none()
                || chain.as_object().ok_or(BackendError)?.keys().any(|k| {
                    ![
                        "family", "table", "name", "type", "hook", "prio", "policy", "handle",
                    ]
                    .contains(&k.as_str())
                })
            {
                return Err(BackendError);
            }
            chain_seen = true;
        } else if let Some(rule) = entry.get("rule") {
            if rule["family"] != expected_family
                || rule["table"] != identity.table_name
                || rule["chain"] != "output"
                || rule["handle"].as_u64().is_none()
                || rule
                    .as_object()
                    .ok_or(BackendError)?
                    .keys()
                    .any(|k| !["family", "table", "chain", "handle", "expr"].contains(&k.as_str()))
            {
                return Err(BackendError);
            }
            rules.push(rule["expr"].as_array().ok_or(BackendError)?);
        } else {
            return Err(BackendError);
        }
    }

    let Some(handle) = table_handle.filter(|_| chain_seen) else {
        return Err(BackendError);
    };
    let mark_expr = match expected_family {
        "ip" => {
            if rules.len() != 1 {
                return Err(BackendError);
            }
            rules[0]
        }
        "ip6" => {
            if rules.len() != 2 || !is_ndp_return_rule(rules[0], egress_ifname) {
                return Err(BackendError);
            }
            rules[1]
        }
        _ => return Err(BackendError),
    };
    if mark_expr.len() != 3
        || !is_cgroup_match(&mark_expr[0], rel_cgroup)
        || !is_counter_expr(&mark_expr[1])
        || !is_mangle_mark_expr(&mark_expr[2], identity.fwmark)
    {
        return Err(BackendError);
    }
    Ok(handle)
}

fn validate_inet_route_table(
    snapshot: &Value,
    identity: &AnchoredRouteIdentity,
    plan: &SelectedProviderPlan,
    rel_cgroup: &str,
) -> Result<(u64, InetMode), BackendError> {
    let entries = snapshot["nftables"].as_array().ok_or(BackendError)?;
    let mut table_handle = None;
    let mut chains = BTreeSet::new();
    let mut rules_by_chain: BTreeMap<String, Vec<&Vec<Value>>> = BTreeMap::new();

    for entry in entries {
        let obj = entry.as_object().ok_or(BackendError)?;
        if obj.len() != 1 {
            return Err(BackendError);
        }
        if entry.get("metainfo").is_some() {
            continue;
        }
        if let Some(table) = entry.get("table") {
            let handle = table["handle"].as_u64().ok_or(BackendError)?;
            if table_handle.is_some()
                || table["family"] != "inet"
                || table["name"] != identity.table_name
                || table["comment"] != identity.marker
                || table
                    .as_object()
                    .ok_or(BackendError)?
                    .keys()
                    .any(|k| !["family", "name", "handle", "comment"].contains(&k.as_str()))
            {
                return Err(BackendError);
            }
            table_handle = Some(handle);
        } else if let Some(chain) = entry.get("chain") {
            let name = chain["name"].as_str().ok_or(BackendError)?;
            let expected_hook = match name {
                "input" => "input",
                "output" => "output",
                "forward" => "forward",
                "egress" => "postrouting",
                _ => return Err(BackendError),
            };
            if !chains.insert(name)
                || chain["family"] != "inet"
                || chain["table"] != identity.table_name
                || chain["type"] != "filter"
                || chain["hook"] != expected_hook
                || chain["prio"] != 0
                || chain["policy"] != "drop"
                || chain["handle"].as_u64().is_none()
                || chain.as_object().ok_or(BackendError)?.keys().any(|k| {
                    ![
                        "family", "table", "name", "type", "hook", "prio", "policy", "handle",
                    ]
                    .contains(&k.as_str())
                })
            {
                return Err(BackendError);
            }
        } else if let Some(rule) = entry.get("rule") {
            if rule["family"] != "inet"
                || rule["table"] != identity.table_name
                || rule["handle"].as_u64().is_none()
                || rule
                    .as_object()
                    .ok_or(BackendError)?
                    .keys()
                    .any(|k| !["family", "table", "chain", "handle", "expr"].contains(&k.as_str()))
            {
                return Err(BackendError);
            }
            let chain_name = rule["chain"].as_str().ok_or(BackendError)?;
            let expr = rule["expr"].as_array().ok_or(BackendError)?;
            rules_by_chain
                .entry(chain_name.to_owned())
                .or_default()
                .push(expr);
        } else {
            return Err(BackendError);
        }
    }

    let handle = table_handle.ok_or(BackendError)?;
    if chains.len() != 4 {
        return Err(BackendError);
    }
    if rules_by_chain.is_empty() {
        return Ok((handle, InetMode::Blocked));
    }
    if rules_by_chain.contains_key("forward") {
        return Err(BackendError);
    }
    let has_v6 = plan.ipv6.is_some();
    let expected_count = if has_v6 { 2 } else { 1 };
    let input_rules = rules_by_chain.get("input").ok_or(BackendError)?;
    let output_rules = rules_by_chain.get("output").ok_or(BackendError)?;
    let egress_rules = rules_by_chain.get("egress").ok_or(BackendError)?;
    if input_rules.len() != expected_count
        || output_rules.len() != expected_count
        || egress_rules.len() != expected_count
    {
        return Err(BackendError);
    }

    let ifname = &plan.egress_ifname;
    // input[0]: iifname <if> ct state { established, related } counter accept
    let in0 = input_rules[0];
    if in0.len() != 4
        || !is_ifname_match(&in0[0], "iifname", ifname)
        || !is_ct_established_related(&in0[1])
        || !is_counter_expr(&in0[2])
        || !is_accept_expr(&in0[3])
    {
        return Err(BackendError);
    }
    // output[0]: socket cgroupv2 == rel_cgroup && meta mark == fwmark counter accept
    let out0 = output_rules[0];
    if out0.len() != 4
        || !is_cgroup_match(&out0[0], rel_cgroup)
        || !is_mark_match(&out0[1], identity.fwmark)
        || !is_counter_expr(&out0[2])
        || !is_accept_expr(&out0[3])
    {
        return Err(BackendError);
    }
    // egress[0]: meta mark == fwmark && oifname <if> counter accept
    let eg0 = egress_rules[0];
    if eg0.len() != 4
        || !is_mark_match(&eg0[0], identity.fwmark)
        || !is_ifname_match(&eg0[1], "oifname", ifname)
        || !is_counter_expr(&eg0[2])
        || !is_accept_expr(&eg0[3])
    {
        return Err(BackendError);
    }
    if has_v6
        && (!is_ndp_rule(input_rules[1], "iifname", ifname)
            || !is_ndp_rule(output_rules[1], "oifname", ifname)
            || !is_ndp_rule(egress_rules[1], "oifname", ifname))
    {
        return Err(BackendError);
    }
    Ok((handle, InetMode::Active))
}

fn is_counter_expr(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if obj.len() != 1 {
        return false;
    }
    let Some(counter) = obj.get("counter").and_then(|c| c.as_object()) else {
        return false;
    };
    counter.len() == 2
        && counter.get("packets").and_then(|p| p.as_u64()).is_some()
        && counter.get("bytes").and_then(|b| b.as_u64()).is_some()
}

fn is_accept_expr(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    obj.len() == 1 && obj.get("accept") == Some(&Value::Null)
}

fn is_return_expr(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    obj.len() == 1 && obj.get("return") == Some(&Value::Null)
}

fn is_ndp_return_rule(expr: &[Value], ifname: &str) -> bool {
    if expr.len() != 4
        || !is_ifname_match(&expr[0], "oifname", ifname)
        || !is_counter_expr(&expr[2])
        || !is_return_expr(&expr[3])
    {
        return false;
    }
    let Some(m) = match_obj(&expr[1], "==") else {
        return false;
    };
    let Some(left) = m.get("left").and_then(|l| l.as_object()) else {
        return false;
    };
    let Some(payload) = left.get("payload").and_then(|p| p.as_object()) else {
        return false;
    };
    if left.len() != 1
        || payload.len() != 2
        || payload.get("protocol").and_then(|p| p.as_str()) != Some("icmpv6")
        || payload.get("field").and_then(|f| f.as_str()) != Some("type")
    {
        return false;
    }
    let Some(items) = string_set_elements(m.get("right")) else {
        return false;
    };
    items.len() == 2
        && items.contains("nd-neighbor-solicit")
        && items.contains("nd-neighbor-advert")
}

fn is_cgroup_match(v: &Value, rel_cgroup: &str) -> bool {
    let Some(m) = match_obj(v, "==") else {
        return false;
    };
    let Some(left) = m.get("left").and_then(|l| l.as_object()) else {
        return false;
    };
    let Some(sock) = left.get("socket").and_then(|s| s.as_object()) else {
        return false;
    };
    left.len() == 1
        && sock.len() == 1
        && sock.get("key").and_then(|k| k.as_str()) == Some("cgroupv2")
        && m.get("right").and_then(|r| r.as_str()) == Some(rel_cgroup)
}

fn is_mark_match(v: &Value, fwmark: u32) -> bool {
    let Some(m) = match_obj(v, "==") else {
        return false;
    };
    is_meta_key(m.get("left"), "mark")
        && m.get("right").and_then(|r| r.as_u64()) == Some(u64::from(fwmark))
}

fn is_mangle_mark_expr(v: &Value, fwmark: u32) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    let Some(mangle) = obj.get("mangle").and_then(|m| m.as_object()) else {
        return false;
    };
    obj.len() == 1
        && mangle.len() == 2
        && is_meta_key(mangle.get("key"), "mark")
        && mangle.get("value").and_then(|val| val.as_u64()) == Some(u64::from(fwmark))
}

fn is_ifname_match(v: &Value, key: &str, ifname: &str) -> bool {
    let Some(m) = match_obj(v, "==") else {
        return false;
    };
    is_meta_key(m.get("left"), key) && m.get("right").and_then(|r| r.as_str()) == Some(ifname)
}

fn is_ct_established_related(v: &Value) -> bool {
    let Some(m) = match_obj(v, "in") else {
        return false;
    };
    let Some(left) = m.get("left").and_then(|l| l.as_object()) else {
        return false;
    };
    let Some(ct) = left.get("ct").and_then(|c| c.as_object()) else {
        return false;
    };
    if left.len() != 1 || ct.len() != 1 || ct.get("key").and_then(|k| k.as_str()) != Some("state") {
        return false;
    }
    let Some(items) = string_set_elements(m.get("right")) else {
        return false;
    };
    items.len() == 2 && items.contains("established") && items.contains("related")
}

fn is_ndp_rule(expr: &[Value], if_key: &str, ifname: &str) -> bool {
    if expr.len() != 4
        || !is_ifname_match(&expr[0], if_key, ifname)
        || !is_counter_expr(&expr[2])
        || !is_accept_expr(&expr[3])
    {
        return false;
    }
    let Some(m) = match_obj(&expr[1], "==") else {
        return false;
    };
    let Some(left) = m.get("left").and_then(|l| l.as_object()) else {
        return false;
    };
    let Some(payload) = left.get("payload").and_then(|p| p.as_object()) else {
        return false;
    };
    if left.len() != 1
        || payload.len() != 2
        || payload.get("protocol").and_then(|p| p.as_str()) != Some("icmpv6")
        || payload.get("field").and_then(|f| f.as_str()) != Some("type")
    {
        return false;
    }
    let Some(items) = string_set_elements(m.get("right")) else {
        return false;
    };
    items.len() == 2
        && items.contains("nd-neighbor-solicit")
        && items.contains("nd-neighbor-advert")
}

fn match_obj<'a>(v: &'a Value, expected_op: &str) -> Option<&'a serde_json::Map<String, Value>> {
    let obj = v.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    let m = obj.get("match")?.as_object()?;
    if m.len() != 3 || m.get("op")?.as_str()? != expected_op {
        return None;
    }
    Some(m)
}

fn is_meta_key(v: Option<&Value>, expected: &str) -> bool {
    let Some(obj) = v.and_then(|x| x.as_object()) else {
        return false;
    };
    let Some(meta) = obj.get("meta").and_then(|m| m.as_object()) else {
        return false;
    };
    obj.len() == 1 && meta.len() == 1 && meta.get("key").and_then(|k| k.as_str()) == Some(expected)
}

fn string_set_elements(v: Option<&Value>) -> Option<BTreeSet<&str>> {
    let value = v?;
    let array = if let Some(arr) = value.as_array() {
        arr
    } else {
        let obj = value.as_object()?;
        if obj.len() != 1 {
            return None;
        }
        obj.get("set")?.as_array()?
    };
    let mut set = BTreeSet::new();
    for item in array {
        let s = item.as_str()?;
        if !set.insert(s) {
            return None;
        }
    }
    Some(set)
}

// --- iproute2 inspection & mutations ---

fn any_ip_state_for_identity(
    net: &PinnedNetwork,
    identity: &AnchoredRouteIdentity,
) -> Result<bool, BackendError> {
    let table_str = identity.table_id_str();
    let mark_hex = identity.fwmark_hex();
    for fam in ["-4", "-6"] {
        let routes = run_ip_json(net, &[fam, "route", "show", "table", "all"])?;
        if !routes_in_table(&routes, &table_str)?.is_empty() {
            return Ok(true);
        }
        let rules = run_ip_json(net, &[fam, "rule", "show"])?;
        for entry in rules.as_array().ok_or(BackendError)? {
            let obj = entry.as_object().ok_or(BackendError)?;
            if rule_touches_identity(obj, identity, &table_str, &mark_hex)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn inspect_ip_state(
    net: &PinnedNetwork,
    identity: &AnchoredRouteIdentity,
    plan: &SelectedProviderPlan,
) -> Result<IpRouteState, BackendError> {
    let v4_routes = run_ip_json(net, &["-4", "route", "show", "table", "all"])?;
    let v4_rules = run_ip_json(net, &["-4", "rule", "show"])?;
    let v6_routes = run_ip_json(net, &["-6", "route", "show", "table", "all"])?;
    let v6_rules = run_ip_json(net, &["-6", "rule", "show"])?;
    validate_ip_state_json(identity, plan, &v4_routes, &v4_rules, &v6_routes, &v6_rules)
}

fn routes_in_table<'a>(
    routes_json: &'a Value,
    table_str: &str,
) -> Result<Vec<&'a serde_json::Map<String, Value>>, BackendError> {
    let routes = routes_json.as_array().ok_or(BackendError)?;
    let mut matched = Vec::new();
    for entry in routes {
        let obj = entry.as_object().ok_or(BackendError)?;
        if obj.get("table").and_then(|v| v.as_str()) == Some(table_str) {
            matched.push(obj);
        }
    }
    Ok(matched)
}

fn validate_ip_state_json(
    identity: &AnchoredRouteIdentity,
    plan: &SelectedProviderPlan,
    v4_routes: &Value,
    v4_rules: &Value,
    v6_routes: &Value,
    v6_rules: &Value,
) -> Result<IpRouteState, BackendError> {
    let v4 = validate_v4_family_state(
        identity,
        &plan.egress_ifname,
        plan.ipv4.as_ref(),
        v4_routes,
        v4_rules,
    )?;
    let v6 = validate_v6_family_state(
        identity,
        &plan.egress_ifname,
        plan.ipv6.as_ref(),
        v6_routes,
        v6_rules,
    )?;
    Ok(IpRouteState { v4, v6 })
}

fn validate_v4_family_state(
    identity: &AnchoredRouteIdentity,
    egress_ifname: &str,
    target: Option<&Ipv4RouteTarget>,
    routes_json: &Value,
    rules_json: &Value,
) -> Result<FamilyIpState, BackendError> {
    let table_str = identity.table_id_str();
    let routes = routes_in_table(routes_json, &table_str)?;
    let Some(target) = target else {
        if !routes.is_empty() || has_matching_rule(rules_json, identity)? {
            return Err(BackendError);
        }
        return Ok(FamilyIpState::default());
    };

    let mut state = FamilyIpState::default();
    let proto_str = identity.protocol_str();
    let dst_str = target.json_dst();
    let gw_str = target.gateway.map(|g| g.to_string());
    let src_str = target.source.map(|s| s.to_string());

    for obj in routes {
        if obj.get("type").and_then(|v| v.as_str()) == Some("7") {
            if state.unreachable_default
                || obj.get("dst").and_then(|v| v.as_str()) != Some("default")
                || obj.get("protocol").and_then(|v| v.as_str()) != Some(&proto_str)
                || obj.get("metric").and_then(|v| v.as_u64()) != Some(ROUTE_METRIC_DEFAULT)
                || obj.get("dev").is_some()
                || obj.get("gateway").is_some()
                || obj.get("prefsrc").is_some()
                || !string_flags(obj.get("flags"))
                || obj.keys().any(|k| {
                    !["type", "dst", "table", "protocol", "metric", "flags"].contains(&k.as_str())
                })
            {
                return Err(BackendError);
            }
            state.unreachable_default = true;
        } else {
            let scope_ok = if target.gateway.is_none() {
                obj.get("scope")
                    .and_then(|v| v.as_str())
                    .is_none_or(|s| s == "253" || s == "0")
            } else {
                obj.get("scope").is_none()
            };
            if state.selected_route
                || obj.get("type").is_some()
                || obj.get("dst").and_then(|v| v.as_str()) != Some(&dst_str)
                || obj.get("dev").and_then(|v| v.as_str()) != Some(egress_ifname)
                || obj.get("protocol").and_then(|v| v.as_str()) != Some(&proto_str)
                || obj.get("metric").and_then(|v| v.as_u64()) != Some(ROUTE_METRIC_SELECTED)
                || obj.get("gateway").and_then(|v| v.as_str()) != gw_str.as_deref()
                || obj.get("prefsrc").and_then(|v| v.as_str()) != src_str.as_deref()
                || !scope_ok
                || !string_flags(obj.get("flags"))
                || obj.keys().any(|k| {
                    ![
                        "dst", "gateway", "dev", "table", "protocol", "scope", "prefsrc", "metric",
                        "flags",
                    ]
                    .contains(&k.as_str())
                })
            {
                return Err(BackendError);
            }
            state.selected_route = true;
        }
    }
    state.rule = validate_owned_rule(rules_json, identity)?;
    Ok(state)
}

fn validate_v6_family_state(
    identity: &AnchoredRouteIdentity,
    egress_ifname: &str,
    target: Option<&Ipv6RouteTarget>,
    routes_json: &Value,
    rules_json: &Value,
) -> Result<FamilyIpState, BackendError> {
    let table_str = identity.table_id_str();
    let routes = routes_in_table(routes_json, &table_str)?;
    let Some(target) = target else {
        if !routes.is_empty() || has_matching_rule(rules_json, identity)? {
            return Err(BackendError);
        }
        return Ok(FamilyIpState::default());
    };

    let mut state = FamilyIpState::default();
    let proto_str = identity.protocol_str();
    let dst_str = target.json_dst();
    let gw_str = target.gateway.map(|g| g.to_string());
    let src_str = target.source.map(|s| s.to_string());

    for obj in routes {
        if obj.get("type").and_then(|v| v.as_str()) == Some("7") {
            if state.unreachable_default
                || obj.get("dst").and_then(|v| v.as_str()) != Some("default")
                || obj.get("protocol").and_then(|v| v.as_str()) != Some(&proto_str)
                || obj.get("metric").and_then(|v| v.as_u64()) != Some(ROUTE_METRIC_DEFAULT)
                || obj
                    .get("dev")
                    .and_then(|v| v.as_str())
                    .is_some_and(|d| d != "lo")
                || obj.get("gateway").is_some()
                || obj.get("prefsrc").is_some()
                || !string_flags(obj.get("flags"))
                || obj.keys().any(|k| {
                    ![
                        "type", "dst", "dev", "table", "protocol", "metric", "flags", "pref",
                    ]
                    .contains(&k.as_str())
                })
            {
                return Err(BackendError);
            }
            state.unreachable_default = true;
        } else {
            if state.selected_route
                || obj.get("type").is_some()
                || obj.get("dst").and_then(|v| v.as_str()) != Some(&dst_str)
                || obj.get("dev").and_then(|v| v.as_str()) != Some(egress_ifname)
                || obj.get("protocol").and_then(|v| v.as_str()) != Some(&proto_str)
                || obj.get("metric").and_then(|v| v.as_u64()) != Some(ROUTE_METRIC_SELECTED)
                || obj.get("gateway").and_then(|v| v.as_str()) != gw_str.as_deref()
                || obj.get("prefsrc").and_then(|v| v.as_str()) != src_str.as_deref()
                || !string_flags(obj.get("flags"))
                || obj.keys().any(|k| {
                    ![
                        "dst", "gateway", "dev", "table", "protocol", "prefsrc", "metric", "flags",
                        "pref",
                    ]
                    .contains(&k.as_str())
                })
            {
                return Err(BackendError);
            }
            state.selected_route = true;
        }
    }
    state.rule = validate_owned_rule(rules_json, identity)?;
    Ok(state)
}

fn string_flags(v: Option<&Value>) -> bool {
    v.and_then(|x| x.as_array())
        .is_some_and(|arr| arr.iter().all(|item| item.as_str().is_some()))
}

fn parse_fwmark_str(raw: &str) -> Option<u32> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u32>().ok()
    }
}

fn rule_touches_identity(
    obj: &serde_json::Map<String, Value>,
    identity: &AnchoredRouteIdentity,
    table_str: &str,
    mark_hex: &str,
) -> Result<bool, BackendError> {
    let prio_match =
        obj.get("priority").and_then(|v| v.as_u64()) == Some(u64::from(identity.priority));
    let table_match = obj.get("table").and_then(|v| v.as_str()) == Some(table_str);
    let mark_match = obj
        .get("fwmark")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s == mark_hex || parse_fwmark_str(s) == Some(identity.fwmark));
    Ok(prio_match || table_match || mark_match)
}

fn has_matching_rule(
    rules_json: &Value,
    identity: &AnchoredRouteIdentity,
) -> Result<bool, BackendError> {
    let rules = rules_json.as_array().ok_or(BackendError)?;
    let table_str = identity.table_id_str();
    let mark_hex = identity.fwmark_hex();
    for entry in rules {
        let obj = entry.as_object().ok_or(BackendError)?;
        if rule_touches_identity(obj, identity, &table_str, &mark_hex)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_owned_rule(
    rules_json: &Value,
    identity: &AnchoredRouteIdentity,
) -> Result<bool, BackendError> {
    let rules = rules_json.as_array().ok_or(BackendError)?;
    let table_str = identity.table_id_str();
    let mark_hex = identity.fwmark_hex();
    let mut found = false;
    for entry in rules {
        let obj = entry.as_object().ok_or(BackendError)?;
        if !rule_touches_identity(obj, identity, &table_str, &mark_hex)? {
            continue;
        }
        if found
            || obj.len() != 4
            || obj.get("priority").and_then(|v| v.as_u64()) != Some(u64::from(identity.priority))
            || obj.get("src").and_then(|v| v.as_str()) != Some("all")
            || obj.get("fwmark").and_then(|v| v.as_str()) != Some(&mark_hex)
            || obj.get("table").and_then(|v| v.as_str()) != Some(&table_str)
        {
            return Err(BackendError);
        }
        found = true;
    }
    Ok(found)
}

fn install_family_routes(
    net: &PinnedNetwork,
    family: &str,
    identity: &AnchoredRouteIdentity,
    egress_ifname: &str,
    dst: &str,
    gateway: Option<String>,
    source: Option<String>,
) -> Result<(), BackendError> {
    let table = identity.table_id_str();
    let proto = identity.protocol_str();
    let prio = identity.priority.to_string();
    let mark = identity.fwmark_hex();
    let default_metric = ROUTE_METRIC_DEFAULT.to_string();
    let selected_metric = ROUTE_METRIC_SELECTED.to_string();

    run_ip(
        net,
        &[
            family,
            "route",
            "add",
            "unreachable",
            "default",
            "table",
            &table,
            "metric",
            &default_metric,
            "proto",
            &proto,
        ],
    )?;

    let mut sel_args = vec![family, "route", "add", dst];
    if let Some(gw) = &gateway {
        sel_args.extend(["via", gw.as_str()]);
    }
    sel_args.extend(["dev", egress_ifname]);
    if let Some(src) = &source {
        sel_args.extend(["src", src.as_str()]);
    }
    sel_args.extend(["table", &table, "metric", &selected_metric, "proto", &proto]);
    run_ip(net, &sel_args)?;

    run_ip(
        net,
        &[
            family, "rule", "add", "priority", &prio, "fwmark", &mark, "lookup", &table,
        ],
    )?;
    Ok(())
}

fn withdraw_ip_state(
    net: &PinnedNetwork,
    identity: &AnchoredRouteIdentity,
    plan: &SelectedProviderPlan,
    ip_state: IpRouteState,
) -> Result<(), BackendError> {
    let table = identity.table_id_str();
    let proto = identity.protocol_str();
    let prio = identity.priority.to_string();
    let mark = identity.fwmark_hex();
    let default_metric = ROUTE_METRIC_DEFAULT.to_string();
    let selected_metric = ROUTE_METRIC_SELECTED.to_string();

    if let Some(target) = &plan.ipv4 {
        withdraw_family(
            net,
            "-4",
            ip_state.v4,
            &plan.egress_ifname,
            &target.ip_dst_arg(),
            target.gateway.map(|g| g.to_string()),
            target.source.map(|s| s.to_string()),
            &table,
            &proto,
            &prio,
            &mark,
            &default_metric,
            &selected_metric,
        )?;
    }
    if let Some(target) = &plan.ipv6 {
        withdraw_family(
            net,
            "-6",
            ip_state.v6,
            &plan.egress_ifname,
            &target.ip_dst_arg(),
            target.gateway.map(|g| g.to_string()),
            target.source.map(|s| s.to_string()),
            &table,
            &proto,
            &prio,
            &mark,
            &default_metric,
            &selected_metric,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn withdraw_family(
    net: &PinnedNetwork,
    family: &str,
    state: FamilyIpState,
    egress_ifname: &str,
    dst: &str,
    gateway: Option<String>,
    source: Option<String>,
    table: &str,
    proto: &str,
    prio: &str,
    mark: &str,
    default_metric: &str,
    selected_metric: &str,
) -> Result<(), BackendError> {
    if state.rule {
        run_ip(
            net,
            &[
                family, "rule", "del", "priority", prio, "fwmark", mark, "lookup", table,
            ],
        )?;
    }
    if state.selected_route {
        let mut del_args = vec![family, "route", "del", dst];
        if let Some(gw) = &gateway {
            del_args.extend(["via", gw.as_str()]);
        }
        del_args.extend(["dev", egress_ifname]);
        if let Some(src) = &source {
            del_args.extend(["src", src.as_str()]);
        }
        del_args.extend(["table", table, "metric", selected_metric, "proto", proto]);
        run_ip(net, &del_args)?;
    }
    if state.unreachable_default {
        run_ip(
            net,
            &[
                family,
                "route",
                "del",
                "unreachable",
                "default",
                "table",
                table,
                "metric",
                default_metric,
                "proto",
                proto,
            ],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Owner, RevisionFence, RouteOwner};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::fs::symlink;

    fn sample_spec(slot: u64, generation: u64) -> RouteSpec {
        RouteSpec {
            key: RouteKey { slot, generation },
            owner: RouteOwner {
                peer: Owner {
                    uid: 1000,
                    pid: 1234,
                },
                start_ticks: 42,
                scope_device: 11,
                scope_inode: 12,
                net_device: 13,
                net_inode: 14,
                user_device: 15,
                user_inode: 16,
                boot_id: boot_id().unwrap(),
            },
            revisions: RevisionFence {
                application: 1,
                group: Some(2),
                profile: 3,
            },
        }
    }

    fn dual_plan(ifname: &str) -> SelectedProviderPlan {
        SelectedProviderPlan {
            egress_ifname: ifname.to_owned(),
            ipv4: Some(Ipv4RouteTarget {
                destination: Ipv4Addr::new(198, 18, 100, 2),
                prefix_len: 32,
                gateway: Some(Ipv4Addr::new(198, 18, 11, 2)),
                source: Some(Ipv4Addr::new(198, 18, 11, 1)),
            }),
            ipv6: Some(Ipv6RouteTarget {
                destination: "fd00:100::2".parse::<Ipv6Addr>().unwrap(),
                prefix_len: 128,
                gateway: Some("fd00:11::2".parse::<Ipv6Addr>().unwrap()),
                source: Some("fd00:11::1".parse::<Ipv6Addr>().unwrap()),
            }),
        }
    }

    fn private_temp() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn constructors_refuse_unauthorized_context_without_writes() {
        let dir = private_temp();
        assert_eq!(
            AnchoredRouteBackend::new(dir.path(), 1000, None).err(),
            Some(BackendError)
        );
        assert_eq!(
            AnchoredRouteBackend::for_fixture(dir.path(), 1000, None).err(),
            Some(BackendError)
        );
        assert!(!dir.path().join("provisioning").exists());
        assert!(!dir.path().join(BINDING_DIR).exists());
    }

    #[test]
    fn route_binding_persistence_detects_tamper_symlinks_and_hardlinks() {
        let dir = private_temp();
        let spec = sample_spec(61, 1);
        let plan = dual_plan("rp_sel");
        let binding = RouteBinding {
            version: 1,
            spec,
            identity: AnchoredRouteIdentity::derive(&spec),
            plan,
            egress_ifindex: 7,
        };
        assert_eq!(load_route_binding(dir.path(), spec.key), Ok(None));
        save_route_binding(dir.path(), &binding).unwrap();
        assert_eq!(
            load_route_binding(dir.path(), spec.key),
            Ok(Some(binding.clone()))
        );

        let path = binding_path(dir.path(), spec.key).unwrap();
        let link = path.with_extension("hard");
        fs::hard_link(&path, &link).unwrap();
        assert_eq!(load_route_binding(dir.path(), spec.key), Err(BackendError));
        fs::remove_file(link).unwrap();

        let mut parsed: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        parsed["binding"]["egress_ifindex"] = serde_json::json!(8);
        fs::write(&path, serde_json::to_vec(&parsed).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_route_binding(dir.path(), spec.key), Err(BackendError));

        fs::remove_file(&path).unwrap();
        symlink("/proc/self/stat", &path).unwrap();
        assert_eq!(load_route_binding(dir.path(), spec.key), Err(BackendError));
        fs::remove_file(&path).unwrap();

        save_route_binding(dir.path(), &binding).unwrap();
        remove_route_binding(dir.path(), spec.key).unwrap();
        assert_eq!(load_route_binding(dir.path(), spec.key), Ok(None));
    }

    #[test]
    fn nft_json_validator_accepts_exact_blocked_active_and_mangle_and_rejects_tamper() {
        let spec = sample_spec(61, 1);
        let id = AnchoredRouteIdentity::derive(&spec);
        let plan = dual_plan("rp_sel");
        let rel = "user.slice/user-1000.slice/roxiproxy-61-1.scope";

        let blocked = serde_json::json!({
            "nftables": [
                {"metainfo": {"version": "1.1.7", "json_schema_version": 1}},
                {"table": {"family": "inet", "name": id.table_name, "handle": 10, "comment": id.marker}},
                {"chain": {"family": "inet", "table": id.table_name, "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
                {"chain": {"family": "inet", "table": id.table_name, "name": "output", "handle": 2, "type": "filter", "hook": "output", "prio": 0, "policy": "drop"}},
                {"chain": {"family": "inet", "table": id.table_name, "name": "forward", "handle": 3, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
                {"chain": {"family": "inet", "table": id.table_name, "name": "egress", "handle": 4, "type": "filter", "hook": "postrouting", "prio": 0, "policy": "drop"}}
            ]
        });
        assert_eq!(
            validate_inet_route_table(&blocked, &id, &plan, rel),
            Ok((10, InetMode::Blocked))
        );

        let active = serde_json::json!({
            "nftables": [
                {"metainfo": {"version": "1.1.7"}},
                {"table": {"family": "inet", "name": id.table_name, "handle": 11, "comment": id.marker}},
                {"chain": {"family": "inet", "table": id.table_name, "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
                {"chain": {"family": "inet", "table": id.table_name, "name": "output", "handle": 2, "type": "filter", "hook": "output", "prio": 0, "policy": "drop"}},
                {"chain": {"family": "inet", "table": id.table_name, "name": "forward", "handle": 3, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
                {"chain": {"family": "inet", "table": id.table_name, "name": "egress", "handle": 4, "type": "filter", "hook": "postrouting", "prio": 0, "policy": "drop"}},
                {"rule": {"family": "inet", "table": id.table_name, "chain": "input", "handle": 5, "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "rp_sel"}},
                    {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}},
                    {"counter": {"packets": 12, "bytes": 1024}},
                    {"accept": null}
                ]}},
                {"rule": {"family": "inet", "table": id.table_name, "chain": "input", "handle": 6, "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "rp_sel"}},
                    {"match": {"op": "==", "left": {"payload": {"protocol": "icmpv6", "field": "type"}}, "right": {"set": ["nd-neighbor-advert", "nd-neighbor-solicit"]}}},
                    {"counter": {"packets": 2, "bytes": 144}},
                    {"accept": null}
                ]}},
                {"rule": {"family": "inet", "table": id.table_name, "chain": "output", "handle": 7, "expr": [
                    {"match": {"op": "==", "left": {"socket": {"key": "cgroupv2"}}, "right": rel}},
                    {"match": {"op": "==", "left": {"meta": {"key": "mark"}}, "right": id.fwmark}},
                    {"counter": {"packets": 15, "bytes": 900}},
                    {"accept": null}
                ]}},
                {"rule": {"family": "inet", "table": id.table_name, "chain": "output", "handle": 8, "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "rp_sel"}},
                    {"match": {"op": "==", "left": {"payload": {"protocol": "icmpv6", "field": "type"}}, "right": {"set": ["nd-neighbor-solicit", "nd-neighbor-advert"]}}},
                    {"counter": {"packets": 1, "bytes": 72}},
                    {"accept": null}
                ]}},
                {"rule": {"family": "inet", "table": id.table_name, "chain": "egress", "handle": 9, "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "mark"}}, "right": id.fwmark}},
                    {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "rp_sel"}},
                    {"counter": {"packets": 15, "bytes": 900}},
                    {"accept": null}
                ]}},
                {"rule": {"family": "inet", "table": id.table_name, "chain": "egress", "handle": 10, "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "rp_sel"}},
                    {"match": {"op": "==", "left": {"payload": {"protocol": "icmpv6", "field": "type"}}, "right": {"set": ["nd-neighbor-solicit", "nd-neighbor-advert"]}}},
                    {"counter": {"packets": 1, "bytes": 72}},
                    {"accept": null}
                ]}}
            ]
        });
        assert_eq!(
            validate_inet_route_table(&active, &id, &plan, rel),
            Ok((11, InetMode::Active))
        );

        let mangle = serde_json::json!({
            "nftables": [
                {"metainfo": {"version": "1.1.7"}},
                {"table": {"family": "ip", "name": id.table_name, "handle": 12, "comment": id.marker}},
                {"chain": {"family": "ip", "table": id.table_name, "name": "output", "handle": 1, "type": "route", "hook": "output", "prio": -150, "policy": "accept"}},
                {"rule": {"family": "ip", "table": id.table_name, "chain": "output", "handle": 2, "expr": [
                    {"match": {"op": "==", "left": {"socket": {"key": "cgroupv2"}}, "right": rel}},
                    {"counter": {"packets": 4, "bytes": 240}},
                    {"mangle": {"key": {"meta": {"key": "mark"}}, "value": id.fwmark}}
                ]}}
            ]
        });
        assert_eq!(
            validate_mangle_route_table(&mangle, "ip", &id, "rp_sel", rel),
            Ok(12)
        );

        let mangle_v6 = serde_json::json!({
            "nftables": [
                {"metainfo": {"version": "1.1.7"}},
                {"table": {"family": "ip6", "name": id.table_name, "handle": 13, "comment": id.marker}},
                {"chain": {"family": "ip6", "table": id.table_name, "name": "output", "handle": 1, "type": "route", "hook": "output", "prio": -150, "policy": "accept"}},
                {"rule": {"family": "ip6", "table": id.table_name, "chain": "output", "handle": 2, "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "rp_sel"}},
                    {"match": {"op": "==", "left": {"payload": {"protocol": "icmpv6", "field": "type"}}, "right": {"set": ["nd-neighbor-solicit", "nd-neighbor-advert"]}}},
                    {"counter": {"packets": 1, "bytes": 72}},
                    {"return": null}
                ]}},
                {"rule": {"family": "ip6", "table": id.table_name, "chain": "output", "handle": 3, "expr": [
                    {"match": {"op": "==", "left": {"socket": {"key": "cgroupv2"}}, "right": rel}},
                    {"counter": {"packets": 4, "bytes": 240}},
                    {"mangle": {"key": {"meta": {"key": "mark"}}, "value": id.fwmark}}
                ]}}
            ]
        });
        assert_eq!(
            validate_mangle_route_table(&mangle_v6, "ip6", &id, "rp_sel", rel),
            Ok(13)
        );

        // Wrong comment, wrong policy, extra forward rule, wrong mark, wrong oifname, wrong cgroup, wrong mangle mark.
        let mut bad = blocked.clone();
        bad["nftables"][1]["table"]["comment"] = serde_json::json!("foreign");
        assert!(validate_inet_route_table(&bad, &id, &plan, rel).is_err());

        let mut bad = blocked.clone();
        bad["nftables"][2]["chain"]["policy"] = serde_json::json!("accept");
        assert!(validate_inet_route_table(&bad, &id, &plan, rel).is_err());

        let mut bad = active.clone();
        bad["nftables"].as_array_mut().unwrap().push(serde_json::json!({
            "rule": {"family": "inet", "table": id.table_name, "chain": "forward", "handle": 99, "expr": [{"accept": null}]}
        }));
        assert!(validate_inet_route_table(&bad, &id, &plan, rel).is_err());

        let mut bad = active.clone();
        bad["nftables"][8]["rule"]["expr"][1]["match"]["right"] = serde_json::json!(id.fwmark + 1);
        assert!(validate_inet_route_table(&bad, &id, &plan, rel).is_err());

        let mut bad = active.clone();
        bad["nftables"][10]["rule"]["expr"][1]["match"]["right"] = serde_json::json!("rp_dir");
        assert!(validate_inet_route_table(&bad, &id, &plan, rel).is_err());

        let mut bad = active;
        bad["nftables"][8]["rule"]["expr"][0]["match"]["right"] = serde_json::json!("wrong.scope");
        assert!(validate_inet_route_table(&bad, &id, &plan, rel).is_err());

        let mut bad_mangle = mangle;
        bad_mangle["nftables"][3]["rule"]["expr"][2]["mangle"]["value"] = serde_json::json!(42);
        assert!(validate_mangle_route_table(&bad_mangle, "ip", &id, "rp_sel", rel).is_err());

        let mut bad_mangle6 = mangle_v6.clone();
        bad_mangle6["nftables"][3]["rule"]["expr"][0]["match"]["right"] =
            serde_json::json!("rp_dir");
        assert!(validate_mangle_route_table(&bad_mangle6, "ip6", &id, "rp_sel", rel).is_err());

        let mut bad_mangle6 = mangle_v6;
        bad_mangle6["nftables"][3]["rule"]["expr"][3] = serde_json::json!({"accept": null});
        assert!(validate_mangle_route_table(&bad_mangle6, "ip6", &id, "rp_sel", rel).is_err());
    }

    #[test]
    fn ip_json_validator_handles_v4_v6_tun_and_rejects_foreign_collisions() {
        let spec = sample_spec(61, 1);
        let id = AnchoredRouteIdentity::derive(&spec);
        let plan = dual_plan("rp_sel");
        let proto = id.protocol_str();
        let table = id.table_id_str();
        let mark = id.fwmark_hex();

        let v4_routes = serde_json::json!([
            {"type": "7", "dst": "default", "table": table, "protocol": proto, "metric": 32767, "flags": []},
            {"dst": "198.18.100.2", "gateway": "198.18.11.2", "dev": "rp_sel", "table": table, "protocol": proto, "prefsrc": "198.18.11.1", "metric": 100, "flags": []},
            {"dst": "198.18.12.0/24", "dev": "rp_dir", "protocol": "2", "scope": "253", "flags": []}
        ]);
        let v6_routes = serde_json::json!([
            {"type": "7", "dst": "default", "dev": "lo", "table": table, "protocol": proto, "metric": 32767, "flags": [], "pref": "medium"},
            {"dst": "fd00:100::2", "gateway": "fd00:11::2", "dev": "rp_sel", "table": table, "protocol": proto, "prefsrc": "fd00:11::1", "metric": 100, "flags": [], "pref": "medium"}
        ]);
        let rules = serde_json::json!([
            {"priority": 0, "src": "all", "table": "255"},
            {"priority": id.priority, "src": "all", "fwmark": mark, "table": table},
            {"priority": 32766, "src": "all", "table": "254"}
        ]);
        let parsed =
            validate_ip_state_json(&id, &plan, &v4_routes, &rules, &v6_routes, &rules).unwrap();
        assert!(parsed.v4.is_complete() && parsed.v6.is_complete());

        // Gateway-less TUN plan (`scope: 253` on IPv4).
        let tun_plan = SelectedProviderPlan {
            egress_ifname: "qa_tun0".to_owned(),
            ipv4: Some(Ipv4RouteTarget {
                destination: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                gateway: None,
                source: None,
            }),
            ipv6: None,
        };
        let tun_v4 = serde_json::json!([
            {"type": "7", "dst": "default", "table": table, "protocol": proto, "metric": 32767, "flags": []},
            {"dst": "default", "dev": "qa_tun0", "table": table, "protocol": proto, "scope": "253", "metric": 100, "flags": ["linkdown"]}
        ]);
        let empty = serde_json::json!([]);
        let parsed_tun =
            validate_ip_state_json(&id, &tun_plan, &tun_v4, &rules, &empty, &empty).unwrap();
        assert!(parsed_tun.v4.is_complete() && parsed_tun.v6.is_empty());

        // Foreign protocol / duplicate route / foreign rule / goto/fwmask rejected.
        let mut bad_proto = v4_routes.clone();
        bad_proto[1]["protocol"] = serde_json::json!("99");
        assert!(
            validate_ip_state_json(&id, &plan, &bad_proto, &rules, &v6_routes, &rules).is_err()
        );

        let mut dup_route = v4_routes.clone();
        let dup_item = dup_route[1].clone();
        dup_route.as_array_mut().unwrap().push(dup_item);
        assert!(
            validate_ip_state_json(&id, &plan, &dup_route, &rules, &v6_routes, &rules).is_err()
        );

        let foreign_rule = serde_json::json!([
            {"priority": id.priority, "src": "all", "table": "59998"}
        ]);
        assert!(
            validate_ip_state_json(&id, &plan, &v4_routes, &foreign_rule, &v6_routes, &rules)
                .is_err()
        );

        let masked_rule = serde_json::json!([
            {"priority": id.priority, "src": "all", "fwmark": mark, "fwmask": "0xffff", "table": table}
        ]);
        assert!(
            validate_ip_state_json(&id, &plan, &v4_routes, &masked_rule, &v6_routes, &rules)
                .is_err()
        );

        // Link check accepts ether/none UP interfaces and rejects loopback or down links.
        let good_link = serde_json::json!([{"ifindex": 4, "ifname": "rp_sel", "flags": ["UP", "LOWER_UP"], "link_type": "ether"}]);
        assert_eq!(
            parse_egress_interface_json(&good_link, "rp_sel", Some(4)),
            Ok(4)
        );
        let tun_link = serde_json::json!([{"ifindex": 5, "ifname": "qa_tun0", "flags": ["POINTOPOINT", "NOARP", "UP"], "link_type": "none"}]);
        assert_eq!(
            parse_egress_interface_json(&tun_link, "qa_tun0", None),
            Ok(5)
        );
        let lo_link = serde_json::json!([{"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK", "UP"], "link_type": "loopback"}]);
        assert!(parse_egress_interface_json(&lo_link, "lo", None).is_err());
        let down_link = serde_json::json!([{"ifindex": 4, "ifname": "rp_sel", "flags": ["BROADCAST"], "link_type": "ether"}]);
        assert!(parse_egress_interface_json(&down_link, "rp_sel", Some(4)).is_err());
    }
}
