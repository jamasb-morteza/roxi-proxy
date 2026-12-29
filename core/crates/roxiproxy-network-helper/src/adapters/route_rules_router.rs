use crate::{
    actions::native_fixture_launcher::check_fixture_context,
    adapters::{
        host_attestation::{PinnedNetwork, ns_identity},
        multi_scope_router::{KernelScopeCounters, parse_scope_counters_json},
    },
    dto::RouteRulesEnforcementSummaryDto,
    models::{
        DestinationRuleAction, DestinationRuleEntry, KernelDnsStrategy, KernelRuleMode,
        RouteRulesEnforcementPlan, ScopeRoutingState, ScopedRouteEntry,
    },
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs::File,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

pub struct RouteRulesRouter {
    net: PinnedNetwork,
    plan: RouteRulesEnforcementPlan,
}

#[derive(Debug, Clone)]
struct InstalledIpRule {
    v6: bool,
    priority: u32,
    fwmark: u32,
    table_id: u32,
}

fn cgroup_match_expr(rel_path: &str) -> String {
    let level = rel_path.split('/').count();
    format!("socket cgroupv2 level {level} \"{rel_path}\"")
}

fn daddr_expr(cidr: &str, is_ipv6: bool) -> String {
    if is_ipv6 {
        format!("ip6 daddr {cidr}")
    } else {
        format!("ip daddr {cidr}")
    }
}

fn push_scope_cap_drops(
    out: &mut String,
    table_name: &str,
    prefix: &str,
    scope: &ScopedRouteEntry,
    comment_id: &str,
) {
    if !scope.caps.ipv4 {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {prefix}meta nfproto ipv4 counter drop comment \"rp:drop:{comment_id}\""
        );
    }
    if !scope.caps.ipv6 {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {prefix}meta nfproto ipv6 counter drop comment \"rp:drop:{comment_id}\""
        );
    }
    if !scope.caps.dns {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {prefix}tcp dport 53 counter drop comment \"rp:drop:{comment_id}\""
        );
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {prefix}udp dport 53 counter drop comment \"rp:drop:{comment_id}\""
        );
    }
    if !scope.caps.quic {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {prefix}udp dport 443 counter drop comment \"rp:drop:{comment_id}\""
        );
    }
    if !scope.caps.tcp {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {prefix}meta l4proto tcp counter drop comment \"rp:drop:{comment_id}\""
        );
    }
    if !scope.caps.udp {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {prefix}meta l4proto udp counter drop comment \"rp:drop:{comment_id}\""
        );
    }
}

fn push_scope_default(out: &mut String, table_name: &str, scope: &ScopedRouteEntry) {
    let id = &scope.scope_id;
    let cg_prefix = scope
        .cgroup_rel_path
        .as_deref()
        .map(|rel| format!("{} ", cgroup_match_expr(rel)))
        .unwrap_or_default();

    if scope.state == ScopeRoutingState::RevokedFailClosed {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {cg_prefix}counter drop comment \"rp:drop:{id}\""
        );
        return;
    }

    push_scope_cap_drops(out, table_name, &cg_prefix, scope, id);
    let _ = writeln!(
        out,
        "add rule inet {table_name} route_out {cg_prefix}meta mark set {:#x} counter accept comment \"rp:accept:{id}\"",
        scope.fwmark
    );
}

fn push_destination_rule(
    out: &mut String,
    plan: &RouteRulesEnforcementPlan,
    rule: &DestinationRuleEntry,
) {
    let t = &plan.base.table_name;
    let cg_prefix = rule
        .cgroup_rel_path
        .as_deref()
        .map(|rel| format!("{} ", cgroup_match_expr(rel)))
        .unwrap_or_default();
    let daddr = daddr_expr(&rule.cidr, rule.is_ipv6);
    let prefix = format!("{cg_prefix}{daddr} ");
    match rule.action {
        DestinationRuleAction::Block => {
            let _ = writeln!(
                out,
                "add rule inet {t} route_out {prefix}counter drop comment \"rp:drop:rule_{}\"",
                rule.rule_id
            );
        }
        DestinationRuleAction::Exclude => {
            let _ = writeln!(
                out,
                "add rule inet {t} route_out {prefix}meta mark set {:#x} counter accept comment \"rp:accept:rule_{}\"",
                plan.direct_bypass.fwmark, rule.rule_id
            );
        }
        DestinationRuleAction::Include => {
            if let Some(target_id) = rule.target_scope_id.as_deref()
                && let Some(scope) = plan.base.scopes.iter().find(|s| s.scope_id == target_id)
            {
                push_scope_cap_drops(out, t, &prefix, scope, &format!("rule_{}", rule.rule_id));
                let _ = writeln!(
                    out,
                    "add rule inet {t} route_out {prefix}meta mark set {:#x} counter accept comment \"rp:accept:rule_{}\"",
                    scope.fwmark, rule.rule_id
                );
            }
        }
    }
}

/// Render an isolated nftables ruleset enforcing RP-06E canonical tier precedence:
/// NDP/Loopback -> EngineBypass -> Explicit Block -> DNS Strategy Gate ->
/// Per-Scope Split-Tunnel Rules -> Whole-Device User Rules ->
/// LocalBypass -> IranBypass -> Scope/Mode Defaults -> Fail-Closed Egress.
pub fn render_route_rules_nft_script(plan: &RouteRulesEnforcementPlan, replace: bool) -> String {
    let t = &plan.base.table_name;
    let m = &plan.base.marker;
    let mut out = String::new();

    if replace {
        let _ = writeln!(out, "flush chain inet {t} route_out");
        let _ = writeln!(out, "flush chain inet {t} egress");
    } else {
        let _ = writeln!(out, "create table inet {t} {{ comment \"{m}\"; }}");
        let _ = writeln!(
            out,
            "add chain inet {t} route_out {{ type route hook output priority -150; policy accept; }}"
        );
        let _ = writeln!(
            out,
            "add chain inet {t} egress {{ type filter hook postrouting priority 0; policy drop; }}"
        );
    }

    // 1. ICMPv6 NDP & Loopback exception.
    let _ = writeln!(
        out,
        "add rule inet {t} route_out icmpv6 type {{ nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept"
    );
    let _ = writeln!(out, "add rule inet {t} route_out oifname \"lo\" accept");
    let _ = writeln!(
        out,
        "add rule inet {t} route_out ip daddr 127.0.0.0/8 accept"
    );
    let _ = writeln!(out, "add rule inet {t} route_out ip6 daddr ::1/128 accept");

    // 2. Engine bypass (highest routing precedence, beats even Block rules).
    let engine_cg = cgroup_match_expr(&plan.base.engine_bypass.cgroup_rel_path);
    let _ = writeln!(
        out,
        "add rule inet {t} route_out {engine_cg} meta mark set {:#x} counter accept comment \"rp:accept:engine\"",
        plan.base.engine_bypass.fwmark
    );

    // 3. Explicit Block rules (per-scope + whole-device).
    for rule in plan
        .rules
        .iter()
        .filter(|r| r.action == DestinationRuleAction::Block)
    {
        push_destination_rule(&mut out, plan, rule);
    }

    // 4. DNS Strategy enforcement gate.
    match plan.dns_strategy {
        KernelDnsStrategy::BlockAll => {
            let _ = writeln!(
                out,
                "add rule inet {t} route_out tcp dport 53 counter drop comment \"rp:drop:dns_block_all\""
            );
            let _ = writeln!(
                out,
                "add rule inet {t} route_out udp dport 53 counter drop comment \"rp:drop:dns_block_all\""
            );
        }
        KernelDnsStrategy::ProviderOnly => {
            // Force all non-engine, non-blocked DNS queries via active provider scopes
            // so Exclude/IranBypass/IncludeOnly rules never leak DNS direct.
            for scope in plan
                .base
                .scopes
                .iter()
                .filter(|s| !s.is_whole_device && s.state == ScopeRoutingState::Active)
            {
                let cg_prefix = scope
                    .cgroup_rel_path
                    .as_deref()
                    .map(|rel| format!("{} ", cgroup_match_expr(rel)))
                    .unwrap_or_default();
                if !scope.caps.dns {
                    let _ = writeln!(
                        out,
                        "add rule inet {t} route_out {cg_prefix}tcp dport 53 counter drop comment \"rp:drop:dns_{}\"",
                        scope.scope_id
                    );
                    let _ = writeln!(
                        out,
                        "add rule inet {t} route_out {cg_prefix}udp dport 53 counter drop comment \"rp:drop:dns_{}\"",
                        scope.scope_id
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "add rule inet {t} route_out {cg_prefix}tcp dport 53 meta mark set {:#x} counter accept comment \"rp:accept:dns_{}\"",
                        scope.fwmark, scope.scope_id
                    );
                    let _ = writeln!(
                        out,
                        "add rule inet {t} route_out {cg_prefix}udp dport 53 meta mark set {:#x} counter accept comment \"rp:accept:dns_{}\"",
                        scope.fwmark, scope.scope_id
                    );
                }
            }
            if let Some(wd) = plan.base.scopes.iter().find(|s| s.is_whole_device) {
                if wd.state == ScopeRoutingState::RevokedFailClosed || !wd.caps.dns {
                    let _ = writeln!(
                        out,
                        "add rule inet {t} route_out tcp dport 53 counter drop comment \"rp:drop:dns_wd\""
                    );
                    let _ = writeln!(
                        out,
                        "add rule inet {t} route_out udp dport 53 counter drop comment \"rp:drop:dns_wd\""
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "add rule inet {t} route_out tcp dport 53 meta mark set {:#x} counter accept comment \"rp:accept:dns_wd\"",
                        wd.fwmark
                    );
                    let _ = writeln!(
                        out,
                        "add rule inet {t} route_out udp dport 53 meta mark set {:#x} counter accept comment \"rp:accept:dns_wd\"",
                        wd.fwmark
                    );
                }
            }
        }
        KernelDnsStrategy::SplitByRule => {}
    }

    // 5. Split-tunnel per-scope (app/group) Include/Exclude rules.
    for rule in plan
        .rules
        .iter()
        .filter(|r| r.cgroup_rel_path.is_some() && r.action != DestinationRuleAction::Block)
    {
        push_destination_rule(&mut out, plan, rule);
    }

    // 6. Whole-device user Include/Exclude rules.
    for rule in plan
        .rules
        .iter()
        .filter(|r| r.cgroup_rel_path.is_none() && r.action != DestinationRuleAction::Block)
    {
        push_destination_rule(&mut out, plan, rule);
    }

    // 7. Local LAN bypass.
    if let Some(ref lan) = plan.base.lan_bypass {
        let _ = writeln!(
            out,
            "add rule inet {t} route_out ip daddr {} counter accept comment \"rp:accept:local_bypass\"",
            lan.ipv4_cidr
        );
        let _ = writeln!(
            out,
            "add rule inet {t} route_out ip6 daddr {} counter accept comment \"rp:accept:local_bypass\"",
            lan.ipv6_cidr
        );
    }

    // 8. Verified Country / Iran bypass CIDRs.
    if let Some(ref iran) = plan.iran_bypass {
        for cidr in &iran.ipv4_cidrs {
            let _ = writeln!(
                out,
                "add rule inet {t} route_out ip daddr {cidr} meta mark set {:#x} counter accept comment \"rp:accept:country_{}\"",
                plan.direct_bypass.fwmark, iran.tag
            );
        }
        for cidr in &iran.ipv6_cidrs {
            let _ = writeln!(
                out,
                "add rule inet {t} route_out ip6 daddr {cidr} meta mark set {:#x} counter accept comment \"rp:accept:country_{}\"",
                plan.direct_bypass.fwmark, iran.tag
            );
        }
    }

    // 9. Scope defaults and Mode default.
    match plan.mode {
        KernelRuleMode::Global => {
            for scope in plan.base.scopes.iter().filter(|s| !s.is_whole_device) {
                push_scope_default(&mut out, t, scope);
            }
            for scope in plan.base.scopes.iter().filter(|s| s.is_whole_device) {
                push_scope_default(&mut out, t, scope);
            }
        }
        KernelRuleMode::IncludeOnly => {
            let _ = writeln!(
                out,
                "add rule inet {t} route_out meta mark set {:#x} counter accept comment \"rp:accept:mode_include_only_direct\"",
                plan.direct_bypass.fwmark
            );
        }
    }

    // Postrouting fail-closed egress enforcement.
    let _ = writeln!(out, "add rule inet {t} egress oifname \"lo\" accept");
    let _ = writeln!(
        out,
        "add rule inet {t} egress icmpv6 type {{ nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept"
    );
    let _ = writeln!(
        out,
        "add rule inet {t} egress meta mark {:#x} oifname \"{}\" counter accept comment \"rp:egress:engine\"",
        plan.base.engine_bypass.fwmark, plan.base.engine_bypass.egress_ifname
    );
    let _ = writeln!(
        out,
        "add rule inet {t} egress meta mark {:#x} oifname \"{}\" counter accept comment \"rp:egress:direct\"",
        plan.direct_bypass.fwmark, plan.direct_bypass.egress_ifname
    );
    if let Some(ref lan) = plan.base.lan_bypass {
        let _ = writeln!(
            out,
            "add rule inet {t} egress oifname \"{}\" ip daddr {} counter accept comment \"rp:egress:local_bypass\"",
            lan.egress_ifname, lan.ipv4_cidr
        );
        let _ = writeln!(
            out,
            "add rule inet {t} egress oifname \"{}\" ip6 daddr {} counter accept comment \"rp:egress:local_bypass\"",
            lan.egress_ifname, lan.ipv6_cidr
        );
    }
    for scope in plan
        .base
        .scopes
        .iter()
        .filter(|s| s.state == ScopeRoutingState::Active)
    {
        let _ = writeln!(
            out,
            "add rule inet {t} egress meta mark {:#x} oifname \"{}\" counter accept comment \"rp:egress:{}\"",
            scope.fwmark, scope.egress_ifname, scope.scope_id
        );
    }
    let _ = writeln!(
        out,
        "add rule inet {t} egress counter drop comment \"rp:egress_drop:unmatched\""
    );

    out
}

pub fn summary_from_plan(plan: &RouteRulesEnforcementPlan) -> RouteRulesEnforcementSummaryDto {
    RouteRulesEnforcementSummaryDto {
        table_name: plan.base.table_name.clone(),
        marker: plan.base.marker.clone(),
        mode: plan.mode,
        dns_strategy: plan.dns_strategy,
        rule_count: plan.rules.len(),
        iran_bypass_enabled: plan.iran_bypass.is_some(),
        fixture_only: true,
        execution_authorized: false,
        host_network_mutated: false,
    }
}

fn run_nft(net: &PinnedNetwork, script: &str) -> Result<(), String> {
    let out = net
        .command("/usr/bin/nft", &["-f", "-"], Some(script))
        .map_err(|_| "failed to invoke nft".to_owned())?;
    if !out.status.success() {
        return Err(format!(
            "nft exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn run_ip(net: &PinnedNetwork, args: &[&str]) -> Result<(), String> {
    let out = net
        .command("/usr/bin/ip", args, None)
        .map_err(|_| format!("failed to invoke ip {args:?}"))?;
    if !out.status.success() {
        return Err(format!(
            "ip {args:?} exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn verify_interface_up(net: &PinnedNetwork, ifname: &str) -> Result<(), String> {
    let out = net
        .command("/usr/bin/ip", &["-j", "link", "show", "dev", ifname], None)
        .map_err(|_| format!("ip link show failed for {ifname}"))?;
    if !out.status.success() {
        return Err(format!("missing interface {ifname}"));
    }
    let items: Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("invalid ip link json: {e}"))?;
    let item = items
        .as_array()
        .and_then(|arr| arr.first())
        .ok_or_else(|| format!("missing interface entry for {ifname}"))?;
    let up = item["flags"]
        .as_array()
        .is_some_and(|flags| flags.iter().any(|f| f.as_str() == Some("UP")));
    if !up || item["ifname"].as_str() != Some(ifname) || ifname == "lo" {
        return Err(format!("interface {ifname} is not UP/valid"));
    }
    Ok(())
}

fn ensure_no_foreign_nft_table(net: &PinnedNetwork, table_name: &str) -> Result<(), String> {
    let list = net
        .nft_json(&["list", "tables"])
        .map_err(|_| "failed to list nft tables".to_owned())?;
    let entries = list["nftables"]
        .as_array()
        .ok_or_else(|| "invalid nftables json".to_owned())?;
    for entry in entries {
        if let Some(tbl) = entry.get("table")
            && tbl["name"].as_str() == Some(table_name)
        {
            return Err(format!(
                "refusing to overwrite pre-existing nft table {table_name}"
            ));
        }
    }
    Ok(())
}

fn verify_owned_table_handle(
    net: &PinnedNetwork,
    table_name: &str,
    marker: &str,
) -> Result<u64, String> {
    let snap = net
        .nft_json(&["list", "table", "inet", table_name])
        .map_err(|_| format!("owned table inet {table_name} missing or unreadable"))?;
    let entries = snap["nftables"]
        .as_array()
        .ok_or_else(|| "invalid nft list table json".to_owned())?;
    for entry in entries {
        if let Some(table) = entry.get("table")
            && table["family"] == "inet"
            && table["name"] == table_name
        {
            if table["comment"] != marker {
                return Err("table comment marker mismatch".to_owned());
            }
            return table["handle"]
                .as_u64()
                .ok_or_else(|| "table handle missing".to_owned());
        }
    }
    Err(format!("owned table inet {table_name} not found"))
}

struct IpBinding<'a> {
    egress_ifname: &'a str,
    v4_gw: Option<Ipv4Addr>,
    v6_gw: Option<Ipv6Addr>,
    fwmark: u32,
    table_id: u32,
    priority: u32,
}

fn install_ip_binding(
    net: &PinnedNetwork,
    binding: &IpBinding<'_>,
    installed_rules: &mut Vec<InstalledIpRule>,
    installed_tables: &mut Vec<(bool, u32)>,
) -> Result<(), String> {
    let table_s = binding.table_id.to_string();
    let prio_s = binding.priority.to_string();
    let mark_s = format!("{:#x}", binding.fwmark);

    if let Some(gw4) = binding.v4_gw {
        let gw_s = gw4.to_string();
        run_ip(
            net,
            &[
                "-4",
                "route",
                "replace",
                "default",
                "via",
                &gw_s,
                "dev",
                binding.egress_ifname,
                "table",
                &table_s,
            ],
        )?;
        installed_tables.push((false, binding.table_id));
        run_ip(
            net,
            &[
                "-4", "rule", "add", "priority", &prio_s, "fwmark", &mark_s, "table", &table_s,
            ],
        )?;
        installed_rules.push(InstalledIpRule {
            v6: false,
            priority: binding.priority,
            fwmark: binding.fwmark,
            table_id: binding.table_id,
        });
    }

    if let Some(gw6) = binding.v6_gw {
        let gw_s = gw6.to_string();
        run_ip(
            net,
            &[
                "-6",
                "route",
                "replace",
                "default",
                "via",
                &gw_s,
                "dev",
                binding.egress_ifname,
                "table",
                &table_s,
            ],
        )?;
        installed_tables.push((true, binding.table_id));
        run_ip(
            net,
            &[
                "-6", "rule", "add", "priority", &prio_s, "fwmark", &mark_s, "table", &table_s,
            ],
        )?;
        installed_rules.push(InstalledIpRule {
            v6: true,
            priority: binding.priority,
            fwmark: binding.fwmark,
            table_id: binding.table_id,
        });
    }
    Ok(())
}

fn rollback_ip(
    net: &PinnedNetwork,
    installed_rules: &[InstalledIpRule],
    installed_tables: &[(bool, u32)],
) {
    for rule in installed_rules.iter().rev() {
        let fam = if rule.v6 { "-6" } else { "-4" };
        let prio_s = rule.priority.to_string();
        let mark_s = format!("{:#x}", rule.fwmark);
        let tbl_s = rule.table_id.to_string();
        let _ = run_ip(
            net,
            &[
                fam, "rule", "del", "priority", &prio_s, "fwmark", &mark_s, "table", &tbl_s,
            ],
        );
    }
    for &(v6, tbl) in installed_tables.iter().rev() {
        let fam = if v6 { "-6" } else { "-4" };
        let tbl_s = tbl.to_string();
        let _ = run_ip(net, &[fam, "route", "flush", "table", &tbl_s]);
    }
}

fn remove_ip_binding(net: &PinnedNetwork, binding: &IpBinding<'_>) {
    let prio_s = binding.priority.to_string();
    let mark_s = format!("{:#x}", binding.fwmark);
    let tbl_s = binding.table_id.to_string();
    if binding.v4_gw.is_some() {
        let _ = run_ip(
            net,
            &[
                "-4", "rule", "del", "priority", &prio_s, "fwmark", &mark_s, "table", &tbl_s,
            ],
        );
        let _ = run_ip(net, &["-4", "route", "flush", "table", &tbl_s]);
    }
    if binding.v6_gw.is_some() {
        let _ = run_ip(
            net,
            &[
                "-6", "rule", "del", "priority", &prio_s, "fwmark", &mark_s, "table", &tbl_s,
            ],
        );
        let _ = run_ip(net, &["-6", "route", "flush", "table", &tbl_s]);
    }
}

impl RouteRulesRouter {
    pub fn apply_fixture(plan: RouteRulesEnforcementPlan) -> Result<Self, String> {
        check_fixture_context().map_err(|e| format!("fixture context required: {e:?}"))?;
        plan.validate().map_err(|e| e.to_owned())?;

        let net_path = Path::new("/proc/self/ns/net");
        let id = ns_identity(net_path).map_err(|_| "stat current netns".to_owned())?;
        let net_file = File::open(net_path).map_err(|e| format!("open current netns: {e}"))?;
        let net = PinnedNetwork::capture(net_file, id, &[])
            .map_err(|_| "capture current netns".to_owned())?;

        verify_interface_up(&net, &plan.base.engine_bypass.egress_ifname)?;
        verify_interface_up(&net, &plan.direct_bypass.egress_ifname)?;
        if let Some(ref lan) = plan.base.lan_bypass {
            verify_interface_up(&net, &lan.egress_ifname)?;
        }
        for scope in &plan.base.scopes {
            verify_interface_up(&net, &scope.egress_ifname)?;
        }
        ensure_no_foreign_nft_table(&net, &plan.base.table_name)?;

        let mut installed_rules = Vec::new();
        let mut installed_tables = Vec::new();

        let ip_setup = (|| -> Result<(), String> {
            install_ip_binding(
                &net,
                &IpBinding {
                    egress_ifname: &plan.base.engine_bypass.egress_ifname,
                    v4_gw: Some(plan.base.engine_bypass.ipv4_gateway),
                    v6_gw: Some(plan.base.engine_bypass.ipv6_gateway),
                    fwmark: plan.base.engine_bypass.fwmark,
                    table_id: plan.base.engine_bypass.table_id,
                    priority: plan.base.engine_bypass.priority,
                },
                &mut installed_rules,
                &mut installed_tables,
            )?;
            install_ip_binding(
                &net,
                &IpBinding {
                    egress_ifname: &plan.direct_bypass.egress_ifname,
                    v4_gw: Some(plan.direct_bypass.ipv4_gateway),
                    v6_gw: Some(plan.direct_bypass.ipv6_gateway),
                    fwmark: plan.direct_bypass.fwmark,
                    table_id: plan.direct_bypass.table_id,
                    priority: plan.direct_bypass.priority,
                },
                &mut installed_rules,
                &mut installed_tables,
            )?;
            for scope in &plan.base.scopes {
                if scope.state == ScopeRoutingState::Active {
                    install_ip_binding(
                        &net,
                        &IpBinding {
                            egress_ifname: &scope.egress_ifname,
                            v4_gw: scope.ipv4_gateway,
                            v6_gw: scope.ipv6_gateway,
                            fwmark: scope.fwmark,
                            table_id: scope.table_id,
                            priority: scope.priority,
                        },
                        &mut installed_rules,
                        &mut installed_tables,
                    )?;
                }
            }
            Ok(())
        })();

        if let Err(err) = ip_setup {
            rollback_ip(&net, &installed_rules, &installed_tables);
            return Err(err);
        }

        let nft_script = render_route_rules_nft_script(&plan, false);
        if let Err(err) = run_nft(&net, &nft_script) {
            rollback_ip(&net, &installed_rules, &installed_tables);
            return Err(err);
        }

        Ok(Self { net, plan })
    }

    pub fn replace_rules(&mut self, next: RouteRulesEnforcementPlan) -> Result<(), String> {
        next.validate().map_err(|e| e.to_owned())?;
        if next.base.table_name != self.plan.base.table_name
            || next.base.marker != self.plan.base.marker
        {
            return Err("cannot change table identity during atomic rule replace".to_owned());
        }
        verify_owned_table_handle(
            &self.net,
            &self.plan.base.table_name,
            &self.plan.base.marker,
        )?;
        let nft_script = render_route_rules_nft_script(&next, true);
        run_nft(&self.net, &nft_script)?;
        self.plan = next;
        Ok(())
    }

    pub fn read_counters(&self) -> Result<BTreeMap<String, KernelScopeCounters>, String> {
        let snap = self
            .net
            .nft_json(&["list", "table", "inet", &self.plan.base.table_name])
            .map_err(|_| "failed to read route rules nft table".to_owned())?;
        parse_scope_counters_json(&snap)
    }

    pub fn summary(&self) -> RouteRulesEnforcementSummaryDto {
        summary_from_plan(&self.plan)
    }

    pub fn teardown(self) -> Result<(), String> {
        let handle = verify_owned_table_handle(
            &self.net,
            &self.plan.base.table_name,
            &self.plan.base.marker,
        )?;
        run_nft(&self.net, &format!("delete table inet handle {handle}\n"))?;
        for scope in &self.plan.base.scopes {
            remove_ip_binding(
                &self.net,
                &IpBinding {
                    egress_ifname: &scope.egress_ifname,
                    v4_gw: scope.ipv4_gateway,
                    v6_gw: scope.ipv6_gateway,
                    fwmark: scope.fwmark,
                    table_id: scope.table_id,
                    priority: scope.priority,
                },
            );
        }
        remove_ip_binding(
            &self.net,
            &IpBinding {
                egress_ifname: &self.plan.direct_bypass.egress_ifname,
                v4_gw: Some(self.plan.direct_bypass.ipv4_gateway),
                v6_gw: Some(self.plan.direct_bypass.ipv6_gateway),
                fwmark: self.plan.direct_bypass.fwmark,
                table_id: self.plan.direct_bypass.table_id,
                priority: self.plan.direct_bypass.priority,
            },
        );
        remove_ip_binding(
            &self.net,
            &IpBinding {
                egress_ifname: &self.plan.base.engine_bypass.egress_ifname,
                v4_gw: Some(self.plan.base.engine_bypass.ipv4_gateway),
                v6_gw: Some(self.plan.base.engine_bypass.ipv6_gateway),
                fwmark: self.plan.base.engine_bypass.fwmark,
                table_id: self.plan.base.engine_bypass.table_id,
                priority: self.plan.base.engine_bypass.priority,
            },
        );
        Ok(())
    }
}
