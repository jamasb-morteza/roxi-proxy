use crate::{
    actions::native_fixture_launcher::check_fixture_context,
    adapters::host_attestation::{PinnedNetwork, ns_identity},
    dto::MultiScopeRoutingSummaryDto,
    models::{MultiScopeRoutingPlan, ScopeRoutingState, ScopedRouteEntry},
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs::File,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelScopeCounters {
    pub egress_packets: u64,
    pub egress_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
}

pub struct MultiScopeRouter {
    net: PinnedNetwork,
    plan: MultiScopeRoutingPlan,
}

#[derive(Debug, Clone)]
struct InstalledRule {
    v6: bool,
    priority: u32,
    fwmark: u32,
    table_id: u32,
}

fn cgroup_match_expr(rel_path: &str) -> String {
    let level = rel_path.split('/').count();
    format!("socket cgroupv2 level {level} \"{rel_path}\"")
}

fn push_scope_rules(out: &mut String, table_name: &str, scope: &ScopedRouteEntry) {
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

    if !scope.caps.ipv4 {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {cg_prefix}meta nfproto ipv4 counter drop comment \"rp:drop:{id}\""
        );
    }
    if !scope.caps.ipv6 {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {cg_prefix}meta nfproto ipv6 counter drop comment \"rp:drop:{id}\""
        );
    }
    if !scope.caps.dns {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {cg_prefix}tcp dport 53 counter drop comment \"rp:drop:{id}\""
        );
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {cg_prefix}udp dport 53 counter drop comment \"rp:drop:{id}\""
        );
    }
    if !scope.caps.quic {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {cg_prefix}udp dport 443 counter drop comment \"rp:drop:{id}\""
        );
    }
    if !scope.caps.tcp {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {cg_prefix}meta l4proto tcp counter drop comment \"rp:drop:{id}\""
        );
    }
    if !scope.caps.udp {
        let _ = writeln!(
            out,
            "add rule inet {table_name} route_out {cg_prefix}meta l4proto udp counter drop comment \"rp:drop:{id}\""
        );
    }
    let _ = writeln!(
        out,
        "add rule inet {table_name} route_out {cg_prefix}meta mark set {:#x} counter accept comment \"rp:accept:{id}\"",
        scope.fwmark
    );
}

pub fn render_nft_script(plan: &MultiScopeRoutingPlan, replace: bool) -> String {
    let t = &plan.table_name;
    let m = &plan.marker;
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

    // 1. ICMPv6 NDP before marking/dropping.
    let _ = writeln!(
        out,
        "add rule inet {t} route_out icmpv6 type {{ nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept"
    );
    // 2. Loopback exception.
    let _ = writeln!(out, "add rule inet {t} route_out oifname \"lo\" accept");
    let _ = writeln!(
        out,
        "add rule inet {t} route_out ip daddr 127.0.0.0/8 accept"
    );
    let _ = writeln!(out, "add rule inet {t} route_out ip6 daddr ::1/128 accept");

    // 3. Engine recursion bypass (highest routing precedence after NDP/loopback).
    let engine_cg = cgroup_match_expr(&plan.engine_bypass.cgroup_rel_path);
    let _ = writeln!(
        out,
        "add rule inet {t} route_out {engine_cg} meta mark set {:#x} counter accept comment \"rp:accept:engine\"",
        plan.engine_bypass.fwmark
    );

    // 4. LAN bypass.
    if let Some(ref lan) = plan.lan_bypass {
        let _ = writeln!(
            out,
            "add rule inet {t} route_out ip daddr {} counter accept",
            lan.ipv4_cidr
        );
        let _ = writeln!(
            out,
            "add rule inet {t} route_out ip6 daddr {} counter accept",
            lan.ipv6_cidr
        );
    }

    // 5. Scoped (group/app) entries before whole-device fallback.
    for scope in plan.scopes.iter().filter(|s| !s.is_whole_device) {
        push_scope_rules(&mut out, t, scope);
    }

    // 6. Whole-device default entry placed last.
    for scope in plan.scopes.iter().filter(|s| s.is_whole_device) {
        push_scope_rules(&mut out, t, scope);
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
        plan.engine_bypass.fwmark, plan.engine_bypass.egress_ifname
    );
    if let Some(ref lan) = plan.lan_bypass {
        let _ = writeln!(
            out,
            "add rule inet {t} egress oifname \"{}\" ip daddr {} counter accept",
            lan.egress_ifname, lan.ipv4_cidr
        );
        let _ = writeln!(
            out,
            "add rule inet {t} egress oifname \"{}\" ip6 daddr {} counter accept",
            lan.egress_ifname, lan.ipv6_cidr
        );
    }
    for scope in plan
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

fn rule_counter(rule: &Value) -> (u64, u64) {
    let Some(exprs) = rule.get("expr").and_then(|v| v.as_array()) else {
        return (0, 0);
    };
    let mut packets = 0u64;
    let mut bytes = 0u64;
    for ex in exprs {
        if let Some(c) = ex.get("counter") {
            packets += c["packets"].as_u64().unwrap_or(0);
            bytes += c["bytes"].as_u64().unwrap_or(0);
        }
    }
    (packets, bytes)
}

pub fn parse_scope_counters_json(
    snapshot: &Value,
) -> Result<BTreeMap<String, KernelScopeCounters>, String> {
    let entries = snapshot["nftables"]
        .as_array()
        .ok_or_else(|| "invalid nftables json: missing nftables array".to_owned())?;
    let mut map: BTreeMap<String, KernelScopeCounters> = BTreeMap::new();
    for entry in entries {
        let Some(rule) = entry.get("rule") else {
            continue;
        };
        let Some(comment) = rule.get("comment").and_then(|v| v.as_str()) else {
            continue;
        };
        let (packets, bytes) = rule_counter(rule);
        if let Some(id) = comment.strip_prefix("rp:accept:") {
            map.entry(id.to_owned()).or_default();
        } else if let Some(id) = comment.strip_prefix("rp:drop:") {
            let slot = map.entry(id.to_owned()).or_default();
            slot.dropped_packets += packets;
            slot.dropped_bytes += bytes;
        } else if let Some(id) = comment.strip_prefix("rp:egress:") {
            let slot = map.entry(id.to_owned()).or_default();
            slot.egress_packets += packets;
            slot.egress_bytes += bytes;
        } else if let Some(id) = comment.strip_prefix("rp:egress_drop:") {
            let slot = map.entry(id.to_owned()).or_default();
            slot.dropped_packets += packets;
            slot.dropped_bytes += bytes;
        }
    }
    Ok(map)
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
        .ok_or_else(|| format!("missing interface array entry for {ifname}"))?;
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

fn parse_fwmark(raw: &Value) -> Option<u32> {
    if let Some(num) = raw.as_u64() {
        return u32::try_from(num).ok();
    }
    if let Some(s) = raw.as_str() {
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            return u32::from_str_radix(hex, 16).ok();
        }
        return s.parse::<u32>().ok();
    }
    None
}

fn ensure_no_rule_or_table_collision(
    net: &PinnedNetwork,
    priorities: &[u32],
    marks: &[u32],
    tables: &[u32],
) -> Result<(), String> {
    for fam in ["-4", "-6"] {
        let out = net
            .command("/usr/bin/ip", &[fam, "-j", "rule", "show"], None)
            .map_err(|_| "failed to list ip rules".to_owned())?;
        if !out.status.success() {
            return Err(format!("ip {fam} rule show failed"));
        }
        let rules: Value =
            serde_json::from_slice(&out.stdout).map_err(|e| format!("ip rule json: {e}"))?;
        if let Some(arr) = rules.as_array() {
            for rule in arr {
                if let Some(prio) = rule["priority"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    && priorities.contains(&prio)
                {
                    return Err(format!("ip {fam} rule priority {prio} already in use"));
                }
                if let Some(mark) = parse_fwmark(&rule["fwmark"])
                    && marks.contains(&mark)
                {
                    return Err(format!("ip {fam} rule fwmark {mark:#x} already in use"));
                }
                if let Some(tbl) = rule["table"].as_str().and_then(|s| s.parse::<u32>().ok())
                    && tables.contains(&tbl)
                {
                    return Err(format!("ip {fam} rule table {tbl} already in use"));
                }
            }
        }
        for &tbl in tables {
            let tbl_s = tbl.to_string();
            let out = net
                .command(
                    "/usr/bin/ip",
                    &[fam, "-j", "route", "show", "table", &tbl_s],
                    None,
                )
                .map_err(|_| "failed to check ip route table".to_owned())?;
            if out.status.success() {
                let routes: Value = serde_json::from_slice(&out.stdout)
                    .map_err(|e| format!("ip route json: {e}"))?;
                if routes.as_array().is_some_and(|arr| !arr.is_empty()) {
                    return Err(format!("ip {fam} route table {tbl} already populated"));
                }
            }
        }
    }
    Ok(())
}

struct IpScopeBinding<'a> {
    egress_ifname: &'a str,
    v4_gw: Option<Ipv4Addr>,
    v6_gw: Option<Ipv6Addr>,
    fwmark: u32,
    table_id: u32,
    priority: u32,
}

fn install_ip_scope(
    net: &PinnedNetwork,
    binding: &IpScopeBinding<'_>,
    installed_rules: &mut Vec<InstalledRule>,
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
        installed_rules.push(InstalledRule {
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
        installed_rules.push(InstalledRule {
            v6: true,
            priority: binding.priority,
            fwmark: binding.fwmark,
            table_id: binding.table_id,
        });
    }

    Ok(())
}

fn list_ip_rules_json(net: &PinnedNetwork, fam: &str) -> Result<Vec<Value>, String> {
    let out = net
        .command("/usr/bin/ip", &[fam, "-j", "rule", "show"], None)
        .map_err(|_| "failed to list ip rules".to_owned())?;
    if !out.status.success() {
        return Err(format!("ip {fam} rule show failed"));
    }
    let rules: Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("ip rule json: {e}"))?;
    Ok(rules.as_array().cloned().unwrap_or_default())
}

fn ip_rule_present(rules: &[Value], target: &InstalledRule) -> bool {
    rules.iter().any(|rule| {
        rule["priority"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            == Some(target.priority)
            && parse_fwmark(&rule["fwmark"]) == Some(target.fwmark)
            && parse_fwmark(&rule["table"]) == Some(target.table_id)
    })
}

fn cleanup_ip_entries(
    net: &PinnedNetwork,
    rules: &[InstalledRule],
    tables: &[(bool, u32)],
) -> Result<(), String> {
    let existing_v4 = if rules.iter().any(|r| !r.v6) {
        list_ip_rules_json(net, "-4")?
    } else {
        Vec::new()
    };
    let existing_v6 = if rules.iter().any(|r| r.v6) {
        list_ip_rules_json(net, "-6")?
    } else {
        Vec::new()
    };

    let mut first_err: Option<String> = None;
    for r in rules {
        let existing = if r.v6 { &existing_v6 } else { &existing_v4 };
        if !ip_rule_present(existing, r) {
            continue;
        }
        let fam = if r.v6 { "-6" } else { "-4" };
        let prio_s = r.priority.to_string();
        let mark_s = format!("{:#x}", r.fwmark);
        let tbl_s = r.table_id.to_string();
        if let Err(err) = run_ip(
            net,
            &[
                fam, "rule", "del", "priority", &prio_s, "fwmark", &mark_s, "table", &tbl_s,
            ],
        ) && first_err.is_none()
        {
            first_err = Some(err);
        }
    }
    for &(v6, tbl) in tables {
        let fam = if v6 { "-6" } else { "-4" };
        let tbl_s = tbl.to_string();
        if let Err(err) = run_ip(net, &[fam, "route", "flush", "table", &tbl_s])
            && first_err.is_none()
        {
            first_err = Some(err);
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn collect_scope_ip_entries(
    scopes: &[ScopedRouteEntry],
    include_revoked: bool,
) -> (Vec<InstalledRule>, Vec<(bool, u32)>) {
    let mut rules = Vec::new();
    let mut tables = Vec::new();
    for scope in scopes {
        if !include_revoked && scope.state != ScopeRoutingState::Active {
            continue;
        }
        if scope.caps.ipv4 && scope.ipv4_gateway.is_some() {
            rules.push(InstalledRule {
                v6: false,
                priority: scope.priority,
                fwmark: scope.fwmark,
                table_id: scope.table_id,
            });
            tables.push((false, scope.table_id));
        }
        if scope.caps.ipv6 && scope.ipv6_gateway.is_some() {
            rules.push(InstalledRule {
                v6: true,
                priority: scope.priority,
                fwmark: scope.fwmark,
                table_id: scope.table_id,
            });
            tables.push((true, scope.table_id));
        }
    }
    (rules, tables)
}

fn remove_scope_ip_state(net: &PinnedNetwork, scope: &ScopedRouteEntry) -> Result<(), String> {
    let (rules, tables) = collect_scope_ip_entries(std::slice::from_ref(scope), true);
    cleanup_ip_entries(net, &rules, &tables)
}

fn capture_fixture_net() -> Result<PinnedNetwork, String> {
    check_fixture_context().map_err(|_| "not inside isolated fixture context".to_owned())?;
    let net_path = Path::new("/proc/self/ns/net");
    let file = File::open(net_path).map_err(|e| format!("open netns failed: {e}"))?;
    let id = ns_identity(net_path).map_err(|_| "netns identity failed".to_owned())?;
    PinnedNetwork::capture(file, id, &[])
        .map_err(|_| "failed to pin isolated network namespace".to_owned())
}

impl MultiScopeRouter {
    pub fn apply_fixture(plan: MultiScopeRoutingPlan) -> Result<Self, String> {
        let net = capture_fixture_net()?;
        Self::apply(net, plan)
    }

    pub(crate) fn apply(net: PinnedNetwork, plan: MultiScopeRoutingPlan) -> Result<Self, String> {
        check_fixture_context().map_err(|_| "not inside isolated fixture context".to_owned())?;
        net.verify()
            .map_err(|_| "network namespace drift".to_owned())?;
        plan.validate().map_err(str::to_owned)?;

        ensure_no_foreign_nft_table(&net, &plan.table_name)?;
        verify_interface_up(&net, &plan.engine_bypass.egress_ifname)?;
        if let Some(ref lan) = plan.lan_bypass {
            verify_interface_up(&net, &lan.egress_ifname)?;
        }
        for scope in &plan.scopes {
            if scope.state == ScopeRoutingState::Active {
                verify_interface_up(&net, &scope.egress_ifname)?;
            }
        }

        let mut priorities = vec![plan.engine_bypass.priority];
        let mut marks = vec![plan.engine_bypass.fwmark];
        let mut tables = vec![plan.engine_bypass.table_id];
        for scope in &plan.scopes {
            priorities.push(scope.priority);
            marks.push(scope.fwmark);
            tables.push(scope.table_id);
        }
        ensure_no_rule_or_table_collision(&net, &priorities, &marks, &tables)?;

        let mut installed_rules = Vec::new();
        let mut installed_tables = Vec::new();

        if let Err(err) = install_ip_scope(
            &net,
            &IpScopeBinding {
                egress_ifname: &plan.engine_bypass.egress_ifname,
                v4_gw: Some(plan.engine_bypass.ipv4_gateway),
                v6_gw: Some(plan.engine_bypass.ipv6_gateway),
                fwmark: plan.engine_bypass.fwmark,
                table_id: plan.engine_bypass.table_id,
                priority: plan.engine_bypass.priority,
            },
            &mut installed_rules,
            &mut installed_tables,
        ) {
            let _ = cleanup_ip_entries(&net, &installed_rules, &installed_tables);
            return Err(err);
        }

        for scope in &plan.scopes {
            if scope.state != ScopeRoutingState::Active {
                continue;
            }
            if let Err(err) = install_ip_scope(
                &net,
                &IpScopeBinding {
                    egress_ifname: &scope.egress_ifname,
                    v4_gw: scope.caps.ipv4.then_some(scope.ipv4_gateway).flatten(),
                    v6_gw: scope.caps.ipv6.then_some(scope.ipv6_gateway).flatten(),
                    fwmark: scope.fwmark,
                    table_id: scope.table_id,
                    priority: scope.priority,
                },
                &mut installed_rules,
                &mut installed_tables,
            ) {
                let _ = cleanup_ip_entries(&net, &installed_rules, &installed_tables);
                return Err(err);
            }
        }

        let nft_script = render_nft_script(&plan, false);
        if let Err(err) = run_nft(&net, &nft_script) {
            let _ = cleanup_ip_entries(&net, &installed_rules, &installed_tables);
            return Err(err);
        }
        if let Err(err) = verify_owned_table_handle(&net, &plan.table_name, &plan.marker) {
            let _ = cleanup_ip_entries(&net, &installed_rules, &installed_tables);
            return Err(err);
        }

        Ok(Self { net, plan })
    }

    pub fn revoke_scope(&mut self, scope_id: &str) -> Result<(), String> {
        check_fixture_context().map_err(|_| "not inside isolated fixture context".to_owned())?;
        self.net
            .verify()
            .map_err(|_| "network namespace drift".to_owned())?;
        verify_owned_table_handle(&self.net, &self.plan.table_name, &self.plan.marker)?;

        let idx = self
            .plan
            .scopes
            .iter()
            .position(|s| s.scope_id == scope_id)
            .ok_or_else(|| format!("unknown scope_id {scope_id}"))?;
        if self.plan.scopes[idx].state == ScopeRoutingState::RevokedFailClosed {
            return Err(format!("scope {scope_id} already revoked"));
        }

        let mut next_plan = self.plan.clone();
        next_plan.scopes[idx].state = ScopeRoutingState::RevokedFailClosed;
        let script = render_nft_script(&next_plan, true);
        run_nft(&self.net, &script)?;
        self.plan = next_plan;

        remove_scope_ip_state(&self.net, &self.plan.scopes[idx])
    }

    pub fn teardown(self) -> Result<(), String> {
        check_fixture_context().map_err(|_| "not inside isolated fixture context".to_owned())?;
        self.net
            .verify()
            .map_err(|_| "network namespace drift".to_owned())?;
        let handle =
            verify_owned_table_handle(&self.net, &self.plan.table_name, &self.plan.marker)?;
        run_nft(&self.net, &format!("delete table inet handle {handle}\n"))?;

        let mut rules = vec![
            InstalledRule {
                v6: false,
                priority: self.plan.engine_bypass.priority,
                fwmark: self.plan.engine_bypass.fwmark,
                table_id: self.plan.engine_bypass.table_id,
            },
            InstalledRule {
                v6: true,
                priority: self.plan.engine_bypass.priority,
                fwmark: self.plan.engine_bypass.fwmark,
                table_id: self.plan.engine_bypass.table_id,
            },
        ];
        let mut tables = vec![
            (false, self.plan.engine_bypass.table_id),
            (true, self.plan.engine_bypass.table_id),
        ];
        let (scope_rules, scope_tables) = collect_scope_ip_entries(&self.plan.scopes, false);
        rules.extend(scope_rules);
        tables.extend(scope_tables);
        cleanup_ip_entries(&self.net, &rules, &tables)
    }

    pub fn read_scope_counters(&self) -> Result<BTreeMap<String, KernelScopeCounters>, String> {
        check_fixture_context().map_err(|_| "not inside isolated fixture context".to_owned())?;
        self.net
            .verify()
            .map_err(|_| "network namespace drift".to_owned())?;
        let _ = verify_owned_table_handle(&self.net, &self.plan.table_name, &self.plan.marker)?;
        let snap = self
            .net
            .nft_json(&["list", "table", "inet", &self.plan.table_name])
            .map_err(|_| format!("failed to list table inet {}", self.plan.table_name))?;
        parse_scope_counters_json(&snap)
    }

    pub fn quarantine_all_for_crash_recovery_fixture(
        plan: &MultiScopeRoutingPlan,
    ) -> Result<MultiScopeRoutingPlan, String> {
        plan.validate().map_err(str::to_owned)?;
        let net = capture_fixture_net()?;
        let _ = verify_owned_table_handle(&net, &plan.table_name, &plan.marker)?;
        let mut quarantined_plan = plan.clone();
        for scope in &mut quarantined_plan.scopes {
            scope.state = ScopeRoutingState::RevokedFailClosed;
        }
        let script = render_nft_script(&quarantined_plan, true);
        run_nft(&net, &script)?;
        let (rules, tables) = collect_scope_ip_entries(&plan.scopes, true);
        cleanup_ip_entries(&net, &rules, &tables)?;
        Ok(quarantined_plan)
    }

    pub fn release_quarantined_fixture(plan: &MultiScopeRoutingPlan) -> Result<(), String> {
        plan.validate().map_err(str::to_owned)?;
        let net = capture_fixture_net()?;
        let handle = verify_owned_table_handle(&net, &plan.table_name, &plan.marker)?;
        run_nft(&net, &format!("delete table inet handle {handle}\n"))?;
        let mut rules = vec![
            InstalledRule {
                v6: false,
                priority: plan.engine_bypass.priority,
                fwmark: plan.engine_bypass.fwmark,
                table_id: plan.engine_bypass.table_id,
            },
            InstalledRule {
                v6: true,
                priority: plan.engine_bypass.priority,
                fwmark: plan.engine_bypass.fwmark,
                table_id: plan.engine_bypass.table_id,
            },
        ];
        let mut tables = vec![
            (false, plan.engine_bypass.table_id),
            (true, plan.engine_bypass.table_id),
        ];
        let (scope_rules, scope_tables) = collect_scope_ip_entries(&plan.scopes, true);
        rules.extend(scope_rules);
        tables.extend(scope_tables);
        cleanup_ip_entries(&net, &rules, &tables)
    }

    pub fn plan(&self) -> &MultiScopeRoutingPlan {
        &self.plan
    }

    pub fn summary(&self) -> MultiScopeRoutingSummaryDto {
        summary_from_plan(&self.plan)
    }
}

pub fn summary_from_plan(plan: &MultiScopeRoutingPlan) -> MultiScopeRoutingSummaryDto {
    let active_scope_count = plan
        .scopes
        .iter()
        .filter(|s| s.state == ScopeRoutingState::Active)
        .count();
    let revoked_scope_count = plan
        .scopes
        .iter()
        .filter(|s| s.state == ScopeRoutingState::RevokedFailClosed)
        .count();
    MultiScopeRoutingSummaryDto {
        table_name: plan.table_name.clone(),
        marker: plan.marker.clone(),
        active_scope_count,
        revoked_scope_count,
        whole_device_enabled: plan
            .scopes
            .iter()
            .any(|s| s.is_whole_device && s.state == ScopeRoutingState::Active),
        lan_bypass_enabled: plan.lan_bypass.is_some(),
        fixture_only: true,
        execution_authorized: false,
    }
}
