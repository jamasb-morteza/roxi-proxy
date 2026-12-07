"""User-side TUN preferences, list downloads and authenticated system service control."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from core_manager import find_core
from tun_rules import build, entries, tun_addresses

ROOT = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "omarchy-app-proxy"
HELPER = Path("/usr/local/lib/omarchy-app-proxy/privileged-tun.py")
SOURCE = "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/"
NAMES = ("geosite-ir.srs", "geoip-ir.srs")


def status():
    # A running service alone is insufficient: require its actual TUN link.
    service_state = "unknown"
    interface_up = False
    known = False
    try:
        service = subprocess.run(
            ["systemctl", "show", "app-proxy-tun.service", "--property=ActiveState", "--value"],
            capture_output=True, text=True, timeout=3)
        link = subprocess.run(["ip", "-j", "link", "show"], capture_output=True, text=True, timeout=3)
        if service.returncode == 0 and link.returncode == 0:
            service_state = service.stdout.strip()
            interfaces = json.loads(link.stdout)
            interface_up = any(item.get("ifname") == "omapp0" and "UP" in item.get("flags", [])
                               for item in interfaces)
            known = service_state in {"active", "inactive", "failed", "activating", "deactivating", "reloading"}
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    try:
        rules = json.loads((ROOT / "iran-rules.json").read_text())
    except (OSError, ValueError):
        rules = {}
    installed = HELPER.is_file() and Path("/usr/bin/sing-box").is_file() and Path("/etc/systemd/system/app-proxy-tun.service").is_file()
    try:
        update_required = installed and (HELPER.parent / "tun_rules.py").read_bytes() != Path(__file__).with_name("tun_rules.py").read_bytes()
    except OSError:
        update_required = installed
    try:
        ipv6_disabled = len(tun_addresses()) == 1
        ipv6_known = True
    except (OSError, ValueError):
        ipv6_disabled = False
        ipv6_known = False
    return {"updateRequired": update_required, "ipv6Disabled": ipv6_disabled, "ipv6Known": ipv6_known, "known": known, "active": known and service_state == "active" and interface_up,
            "serviceActive": service_state in {"active", "activating", "deactivating", "reloading"},
            "serviceState": service_state, "interfaceUp": interface_up, "installed": installed,
            "rulesUpdated": rules.get("updated_at", 0)}

def download_rules():
    executable = find_core("sing-box")
    if not executable:
        raise ValueError("Install sing-box before downloading routing lists.")
    destination = ROOT / "iran-rules"
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        for name in NAMES:
            path = Path(folder) / name
            result = subprocess.run(["curl", "--fail", "--silent", "--location", "--max-time", "25",
                                     "--max-filesize", str(16 * 1024 * 1024),
                                     "--proto", "=https", "--proto-redir", "=https",
                                     "--output", str(path), SOURCE + name], capture_output=True, timeout=30)
            if result.returncode:
                raise ValueError("Could not download Iranian routing lists. Existing lists were kept.")
            result = subprocess.run([executable, "rule-set", "decompile", str(path), "-o", "/dev/null"],
                                    capture_output=True, timeout=10)
            if result.returncode:
                raise ValueError("A downloaded routing list is invalid. Existing lists were kept.")
        # Keep a versioned pair so a failed update cannot mix old and new list files.
        version = destination / str(time.time_ns())
        version.mkdir(mode=0o700)
        for name in NAMES:
            os.replace(Path(folder) / name, version / name)
        data = {"updated_at": int(time.time()), "files": {name: str(version / name) for name in NAMES}}
        with tempfile.NamedTemporaryFile(mode="w", dir=ROOT, delete=False) as handle:
            json.dump(data, handle)
        os.replace(handle.name, ROOT / "iran-rules.json")
    return "Iranian domain and IP lists updated."


def request_for(state, port):
    settings = state.get("systemTun", {})
    paths = [path for engine in ("sing-box", "xray", "ssh") if (path := find_core(engine))]
    request = {"port": port, "core_paths": paths, "include": settings.get("include", ""),
               "exclude": settings.get("exclude", ""), "iran": settings.get("iran", False),
               "mode": settings.get("mode", "global")}
    if request["iran"]:
        try:
            request["iran_files"] = json.loads((ROOT / "iran-rules.json").read_text())["files"]
        except (OSError, ValueError, KeyError):
            raise ValueError("Download Iranian routing lists before enabling Iran bypass.") from None
    build(request)
    return request


def authenticate(action, request_path=None):
    if not HELPER.is_file():
        raise ValueError("Install TUN support first.")
    command = ["/usr/bin/pkexec", "/usr/bin/python3", "-I", str(HELPER), action]
    if request_path:
        command.append(str(request_path))
    # Omarchy supplies the reason beside the normal polkit administrator prompt.
    subprocess.run(["omarchy-shell", "-q", "omarchy.polkit", "expect", " ".join(command[1:]),
                    "RoxiProxy Plugin needs administrator access to change system TUN routing"],
                   capture_output=True, timeout=5)
    result = subprocess.run(command, capture_output=True, text=True, timeout=180)
    if result.returncode:
        if result.returncode == 126:
            raise ValueError("Administrator approval was cancelled. Click Connect again when ready.")
        if result.returncode == 127:
            raise ValueError("Administrator authorization failed. If no password prompt appeared, enable Omarchy Polkit Agent: omarchy plugin enable omarchy.polkit")
        try:
            response = json.loads(result.stdout)
        except (ValueError, TypeError):
            response = {}
        if isinstance(response, dict) and response.get("ok") is False:
            raise ValueError("TUN configuration or service startup failed. The helper attempted to restore the previous configuration. Refresh and check system service diagnostics.")
        raise ValueError("TUN operation failed. Refresh to inspect the actual service and interface state.")
    return "TUN enabled." if action == "apply" else "TUN disabled."


def launch_setup():
    script = Path(__file__).parent / "setup-tun.sh"
    subprocess.Popen(["omarchy-launch-terminal", "--", "/bin/bash", str(script)],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def validate_preferences(data, state):
    if data.get("profile") not in state["profiles"]:
        raise ValueError("Select a proxy for system TUN.")
    if data.get("mode") not in {"global", "include"} or type(data.get("iran")) is not bool:
        raise ValueError("Invalid system routing preferences.")
    entries(data.get("include", ""))
    entries(data.get("exclude", ""))
    return {key: data[key] for key in ("profile", "mode", "iran", "include", "exclude")}
