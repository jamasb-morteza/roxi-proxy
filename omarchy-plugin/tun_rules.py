"""Validate declarative routing preferences and build the privileged TUN configuration."""
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit


def entries(raw):
    if not isinstance(raw, str) or len(raw) > 65536:
        raise ValueError("Routing lists must be text under 64 KiB.")
    domains, networks = [], []
    for line in raw.splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        if "://" in value:
            uri = urlsplit(value)
            if uri.scheme not in {"http", "https"} or not uri.hostname or uri.username:
                raise ValueError("Use HTTP(S) URLs, domains, IPs or CIDR networks.")
            value = uri.hostname
        value = value.removeprefix("*.").removeprefix(".").rstrip(".")
        try:
            networks.append(str(ipaddress.ip_network(value, strict=False)))
            continue
        except ValueError:
            pass
        try:
            value = value.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError("Invalid domain in routing list.") from None
        if len(value) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                       for label in value.split(".")):
            raise ValueError("Use domain names, IPs or CIDR networks. URL paths are not routing criteria.")
        domains.append(value)
    if len(domains) + len(networks) > 1000:
        raise ValueError("Use at most 1000 entries in each routing list.")
    return list(dict.fromkeys(domains)), list(dict.fromkeys(networks))


def match_rules(domains, networks, outbound):
    rules = []
    if domains:
        rules.append({"domain_suffix": domains, "action": "route", "outbound": outbound})
    if networks:
        rules.append({"ip_cidr": networks, "action": "route", "outbound": outbound})
    return rules


def tun_addresses():
    # Respect the host IPv6 policy. Never change sysctl from the helper.
    root=Path("/proc/sys/net/ipv6/conf")
    try:
        disabled=[(root/name/"disable_ipv6").read_text().strip() for name in ("all","default")]
    except FileNotFoundError:
        # Kernel built without IPv6 support.
        if not root.exists():
            return ["172.30.254.1/30"]
        raise ValueError("Cannot determine host IPv6 configuration.") from None
    if disabled==["1","1"]:
        return ["172.30.254.1/30"]
    if disabled==["0","0"]:
        return ["172.30.254.1/30","fdad:eead:1::1/126"]
    raise ValueError("Mixed IPv6 policy; resolve host IPv6 settings before using whole-device routing.")


def build(request, rule_dir="/etc/omarchy-app-proxy/rules"):
    port = request.get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid local proxy port.")
    included, include_ips = entries(request.get("include", ""))
    excluded, exclude_ips = entries(request.get("exclude", ""))
    paths = request.get("core_paths", [])
    if not isinstance(paths, list) or not paths or len(paths) > 10 or any(
        not isinstance(p, str) or not p.startswith("/") or len(p) > 4096 for p in paths
    ):
        raise ValueError("Invalid core executable paths.")
    iran = request.get("iran", False)
    if type(iran) is not bool:
        raise ValueError("Invalid Iran bypass setting.")
    mode = request.get("mode", "global")
    if mode not in {"global", "include"}:
        raise ValueError("Choose global routing or include-only routing.")
    rules = [
        {"process_path": list(dict.fromkeys(paths + ["/usr/bin/sing-box"])),
         "action": "route", "outbound": "direct"},
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
    ]
    rules += match_rules(included, include_ips, "proxy")
    rules += match_rules(excluded, exclude_ips, "direct")
    rules.append({"ip_is_private": True, "action": "route", "outbound": "direct"})
    dns_rules = []
    if included:
        dns_rules.append({"domain_suffix": included, "server": "remote", "action": "route"})
    if excluded:
        dns_rules.append({"domain_suffix": excluded, "server": "bootstrap", "action": "route"})
    rule_sets = []
    if iran:
        rules += [{"domain_suffix": ["ir"], "action": "route", "outbound": "direct"},
                  {"rule_set": ["iran-domains", "iran-ips"], "action": "route", "outbound": "direct"}]
        dns_rules += [{"domain_suffix": ["ir"], "server": "bootstrap", "action": "route"},
                      {"rule_set": ["iran-domains"], "server": "bootstrap", "action": "route"}]
        rule_sets = [
            {"type": "local", "tag": "iran-domains", "format": "binary", "path": rule_dir + "/geosite-ir.srs"},
            {"type": "local", "tag": "iran-ips", "format": "binary", "path": rule_dir + "/geoip-ir.srs"},
        ]
    return {
        "log": {"level": "warn"},
        "dns": {"servers": [
            {"type": "local", "tag": "bootstrap"},
            {"type": "https", "tag": "remote", "server": "1.1.1.1",
             "path": "/dns-query", "detour": "proxy"}],
            "rules": dns_rules, "final": "remote" if mode == "global" else "bootstrap",
            "strategy": "prefer_ipv4"},
        "inbounds": [{"type": "tun", "tag": "system", "interface_name": "omapp0",
                      "address": tun_addresses(),
                      "auto_route": True, "auto_redirect": True, "strict_route": True,
                      "dns_mode": "hijack"}],
        "outbounds": [{"type": "direct", "tag": "direct"},
                      {"type": "socks", "tag": "proxy", "server": "127.0.0.1",
                       "server_port": port, "version": "5"}],
        "route": {"auto_detect_interface": True, "default_domain_resolver": "bootstrap",
                  "rules": rules, "rule_set": rule_sets,
                  "final": "proxy" if mode == "global" else "direct"},
    }
