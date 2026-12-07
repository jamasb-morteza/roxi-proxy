"""Discover installed cores and launch package installation in a desktop terminal."""
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "omarchy-app-proxy"
PLUGIN = Path(__file__).parent


def find_core(engine):
    if engine not in {"sing-box", "xray", "ssh"}:
        raise ValueError("Unsupported core.")
    try:
        selected = json.loads((ROOT / "cores.json").read_text()).get(engine)
    except (OSError, ValueError):
        selected = None
    home = Path.home()
    candidates = [selected, shutil.which(engine), PLUGIN / "bin" / engine]
    if engine in {"xray", "sing-box"}:
        relative = "xray/xray" if engine == "xray" else "sing_box/sing-box"
        candidates += [home / "Apps/VPN/v2rayN/opt/v2rayN/bin" / relative,
                       home / ".local/share/v2rayN/bin" / relative,
                       Path("/opt/v2rayN/bin") / relative,
                       Path("/usr/lib/v2rayN/bin") / relative]
        # An explicitly selected v2rayN data folder can also locate its bundled cores.
        try:
            state = json.loads((ROOT / "state.json").read_text())
            database = Path(state["sources"]["v2rayn"])
            candidates.append(database.parent.parent / "bin" / relative)
        except (OSError, ValueError, KeyError):
            pass
    for candidate in candidates:
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return str(Path(candidate).resolve())
    return None


def status():
    result = []
    for engine in ("sing-box", "xray", "ssh"):
        path = find_core(engine)
        version = ""
        if path:
            try:
                output = subprocess.run([path, "-V" if engine == "ssh" else "version"],
                                        capture_output=True, text=True, timeout=4)
                version = (output.stdout or output.stderr).splitlines()[0][:150]
            except (OSError, subprocess.SubprocessError, IndexError):
                version = "Could not read version"
        result.append({"engine": engine, "path": path or "", "version": version})
    return result


def install(engine):
    packages = {"sing-box": ["omarchy", "pkg", "add", "sing-box"],
                "xray": ["yay", "-S", "--needed", "xray-bin"],
                "ssh": ["omarchy", "pkg", "add", "openssh"]}
    if engine not in packages:
        raise ValueError("Unsupported core.")
    # A visible terminal owns package-manager authentication and AUR review.
    command = ["omarchy-launch-terminal", "--", "/bin/bash", "-c",
               '"$@"; result=$?; printf "\nPress Enter to close…"; read -r; exit "$result"',
               "app-proxy-install", *packages[engine]]
    subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)
