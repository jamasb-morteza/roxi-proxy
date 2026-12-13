"""Application-specific HTTPS probes; shared TUN counters are activity only.

These probes establish unauthenticated endpoint reachability only. They do not
validate login, account authorization, every app API, UDP/QUIC, or child-process
coverage. Telegram's native MTProto transport is deliberately not represented
by an unrelated HTTPS check.
"""
import os
import re
import subprocess
import time
from urllib.parse import urlsplit

import routing_policy
from tun_rules import entries

PROXY_ENVIRONMENT = {
    "ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "FTP_PROXY", "SOCKS_PROXY",
}
CONNECT_TIMEOUT = 5
MAX_TIME = 12

APPLICATIONS = {
    "chatgpt.desktop": {
        "label": "ChatGPT",
        "scope": "Unauthenticated OpenAI HTTPS reachability; sign-in, account authorization and all app APIs are not tested.",
        "targets": (
            ("OpenAI API", "https://api.openai.com/v1/models"),
            ("OpenAI authentication", "https://auth.openai.com/"),
        ),
    },
    "antigravity.desktop": {
        "label": "Antigravity",
        "scope": "Unauthenticated Google/Antigravity HTTPS reachability; sign-in, account authorization and all app APIs are not tested.",
        "targets": (
            ("Antigravity web", "https://antigravity.google/"),
            ("Cloud Code API", "https://cloudcode-pa.googleapis.com/"),
            ("Google authentication", "https://accounts.google.com/"),
        ),
    },
    "org.telegram.desktop.desktop": {
        "label": "Telegram",
        "supported": False,
        "scope": "Telegram Desktop uses native MTProto/DC transport. An HTTPS check would not prove native connectivity.",
        "targets": (),
    },
}


def _host(url):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Application probe targets must be fixed HTTPS URLs.")
    return parsed.hostname.lower()


def tun_counters():
    result = subprocess.run(
        ["ip", "-j", "-s", "link", "show", "dev", "omapp0"],
        capture_output=True, text=True, timeout=3,
    )
    if result.returncode:
        raise OSError("TUN interface counters are unavailable.")
    import json
    links = json.loads(result.stdout)
    if len(links) != 1 or links[0].get("ifname") != "omapp0":
        raise OSError("TUN interface is unavailable.")
    stats = links[0].get("stats64") or links[0].get("stats") or {}
    return (
        int(stats.get("rx", {}).get("bytes", 0)),
        int(stats.get("tx", {}).get("bytes", 0)),
    )


def _message(returncode, status, tls_verified, connect_status):
    if connect_status not in (0, 200):
        return f"HTTP proxy CONNECT failed ({connect_status})."
    if returncode == 28:
        return "Connection timed out."
    if returncode in (5, 6):
        return "DNS resolution failed."
    if returncode == 7:
        return "Could not connect to the selected route."
    if not tls_verified:
        return "TLS certificate verification failed."
    if 500 <= status <= 599:
        return f"Remote service returned HTTP {status}."
    if status:
        return f"Unexpected HTTP response ({status})."
    return f"HTTPS request failed (curl exit {returncode})."


def check_target(url, *, port=None, scheme=None, require_tun=False):
    host = _host(url)
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        raise ValueError("Invalid application probe proxy port.")
    if (port is None) != (scheme is None):
        raise ValueError("Proxy port and protocol must be provided together.")
    if scheme not in (None, "socks5h", "http"):
        raise ValueError("Unsupported application probe proxy protocol.")
    if require_tun and port is not None:
        raise ValueError("A TUN probe cannot also select an application proxy.")

    try:
        before = tun_counters() if require_tun else None
    except OSError:
        return {
            "name": host, "host": host, "success": False,
            "http_status": 0, "tls_verified": False, "latency_ms": None,
            "routed_via_tun": False, "tun_activity_observed": False, "message": "TUN interface counters are unavailable; route cannot be attested.",
        }
    environment = {key: value for key, value in os.environ.items()
                   if key.upper() not in PROXY_ENVIRONMENT}
    command = [
        "curl", "-q", "--silent", "--output", "/dev/null",
        "--write-out", "%{http_code}\n%{ssl_verify_result}\n%{http_connect}\n%{time_total}",
        "--location", "--max-redirs", "5",
        "--connect-timeout", str(CONNECT_TIMEOUT), "--max-time", str(MAX_TIME),
        "--proto", "=https", "--proto-redir", "=https",
    ]
    if port is not None:
        command += ["--proxy", f"{scheme}://127.0.0.1:{port}", "--noproxy", ""]
    else:
        command += ["--noproxy", "*"]
    command.append(url)

    started = time.monotonic()
    try:
        result = subprocess.run(command, capture_output=True, text=True, env=environment,
                                timeout=MAX_TIME + 2)
        elapsed = round((time.monotonic() - started) * 1000)
        fields = result.stdout.strip().splitlines()
        status = int(fields[0]) if len(fields) > 0 and fields[0].isdigit() else 0
        tls_code = int(fields[1]) if len(fields) > 1 and fields[1].isdigit() else -1
        connect_status = int(fields[2]) if len(fields) > 2 and fields[2].isdigit() else 0
        try:
            latency = round(float(fields[3]) * 1000) if len(fields) > 3 else elapsed
        except (ValueError, OverflowError):
            latency = elapsed
        tls_verified = result.returncode == 0 and tls_code == 0
        proxy_connected = port is None or scheme != "http" or connect_status == 200
        reachable = result.returncode == 0 and tls_verified and proxy_connected and 200 <= status < 500
        tun_activity_observed = False
        if require_tun:
            after = tun_counters()
            tun_activity_observed = sum(after) > sum(before)
            if not tun_activity_observed:
                reachable = False
        if reachable:
            message = f"HTTPS reachable (HTTP {status})."
            if require_tun:
                message += " Shared TUN activity observed; this request path is unverified."
        elif require_tun and not tun_activity_observed:
            message = "Endpoint responded, but no traffic was observed on omapp0; TUN route is not attested."
        else:
            message = _message(result.returncode, status, tls_verified, connect_status)
        return {
            "name": host, "host": host, "success": reachable,
            "http_status": status, "tls_verified": tls_verified,
            "latency_ms": latency if latency >= 0 else None,
            "routed_via_tun": False, "tun_activity_observed": tun_activity_observed, "message": message,
        }
    except (OSError, subprocess.SubprocessError):
        return {
            "name": host, "host": host, "success": False,
            "http_status": 0, "tls_verified": False, "latency_ms": None,
            "routed_via_tun": False, "tun_activity_observed": False, "message": "Could not complete the bounded HTTPS probe.",
        }


def _failure(app_id, route, message, *, supported=True, scope=""):
    return {
        "supported": supported, "success": False,
        "status": "failed" if supported else "unsupported",
        "checked_at": int(time.time()), "latency_ms": None,
        "message": message, "route_mode": route.get("effectiveMode", "unknown"),
        "route_source": route.get("policySource", "unknown"),
        "transport": "unavailable", "profile_id": route.get("profile"),
        "scope": scope, "targets": [],
    }


def _domain_matches(host, domains):
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _system_tun_covers(state, spec):
    settings = state.get("systemTun", {})
    mode = settings.get("mode", "global")
    include_domains, include_networks = entries(settings.get("include", ""))
    exclude_domains, _ = entries(settings.get("exclude", ""))
    hosts = [_host(url) for _, url in spec["targets"]]
    included = [_domain_matches(host, include_domains) for host in hosts]
    if mode == "include":
        if all(included):
            return True, None
        if include_networks:
            return False, "Include-only routing contains IP/CIDR rules; hostname routing cannot be safely attested without resolving the application's destinations."
        return False, "The application's probe destinations are not covered by Whole Device Include rules."
    if mode != "global":
        return False, "Unknown Whole Device routing mode."
    for host, explicitly_included in zip(hosts, included):
        if explicitly_included:
            continue
        if _domain_matches(host, exclude_domains):
            return False, "An Exclude rule bypasses an application probe destination."
        if settings.get("iran") and (host == "ir" or host.endswith(".ir")):
            return False, "Iran bypass rules send an application probe destination directly."
    return True, None


def probe_application(app_id, state, installed_entries, tun_status, runtime_proxy, scheme_for_app):
    spec = APPLICATIONS.get(app_id)
    if spec is None:
        raise ValueError("No application-specific connectivity probe is defined for this application.")
    if spec.get("supported") is False:
        route = routing_policy.resolve(state, state.get("apps", {}).get(app_id, {}), tun_status)
        return _failure(app_id, route, spec["scope"], supported=False, scope=spec["scope"])
    entry = installed_entries.get(app_id)
    if entry is None:
        raise ValueError("The application's desktop launcher is not installed.")
    app = state.get("apps", {}).get(app_id, {})
    route = routing_policy.resolve(state, app, tun_status)
    if route.get("blocked"):
        return _failure(app_id, route, "The application's configured routing policy is blocked.")
    port = None
    scheme = None
    require_tun = False
    transport = "unavailable"
    profile_id = route.get("profile")
    if route.get("effectiveMode") == "application_proxy":
        profile = state.get("profiles", {}).get(profile_id)
        if profile is None:
            return _failure(app_id, route, "The application's selected proxy profile is missing.")
        from application_detection.detector import argv_for
        command = argv_for(entry[1])
        scheme = scheme_for_app(command, profile["engine"])
        if scheme is None:
            return _failure(app_id, route, "This application requires an HTTP-capable mixed proxy.")
        try:
            port = runtime_proxy(profile_id, profile)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return _failure(app_id, route, "The selected application proxy could not start or is not ready.")
        transport = "HTTP" if scheme == "http" else "SOCKS5"
    elif route.get("effectiveMode") in {"follow_system", "unmanaged"} and tun_status.get("active"):
        covered, reason = _system_tun_covers(state, spec)
        if not covered:
            return _failure(app_id, route, reason or "Whole Device rules do not cover this application.")
        require_tun = True
        transport = "WHOLE_DEVICE_TUN"
        profile_id = state.get("systemTun", {}).get("profile")
    else:
        return _failure(app_id, route, "No active RoxiProxy route is available for this application.")

    started = time.monotonic()
    targets = [
        check_target(url, port=port, scheme=scheme, require_tun=require_tun)
        for _, url in spec["targets"]
    ]
    success_count = sum(1 for target in targets if target["success"])
    success = bool(targets) and success_count == len(targets)
    return {
        "supported": True, "success": success,
        "status": "reachable" if success else "failed",
        "checked_at": int(time.time()),
        "latency_ms": round((time.monotonic() - started) * 1000),
        "message": f"{success_count}/{len(targets)} application endpoints reachable.",
        "route_mode": route.get("effectiveMode", "unknown"),
        "route_source": route.get("policySource", "unknown"),
        "transport": transport, "profile_id": profile_id,
        "scope": ("Shared TUN counters are not per-request route evidence. " if require_tun else "") + spec["scope"], "targets": targets,
    }
