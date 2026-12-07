#!/usr/bin/python3
"""Root-owned entry point. Accepts declarative routing data, never shell commands."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

# Installed alongside this module by setup-tun.sh, owned by root.
sys.path.insert(0, "/usr/local/lib/omarchy-app-proxy")
from tun_rules import build

DIRECTORY = Path("/etc/omarchy-app-proxy")
SERVICE = "app-proxy-tun.service"


def atomic(path, content):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        handle.write(content)
        filename = handle.name
    os.replace(filename, path)


def user_file(path, uid, limit):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_size > limit:
            raise ValueError("Invalid input file ownership, type or size.")
        data = handle.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Input file exceeds the size limit.")
        return data


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=20)


def apply(path, uid):
    request = json.loads(user_file(path, uid, 1024 * 1024))
    config = build(request)
    changes = {DIRECTORY / "system.json": json.dumps(config).encode()}
    if request.get("iran"):
        sources = request.get("iran_files")
        if not isinstance(sources, dict) or set(sources) != {"geosite-ir.srs", "geoip-ir.srs"}:
            raise ValueError("Download the Iranian routing lists first.")
        for name, source in sources.items():
            changes[DIRECTORY / "rules" / name] = user_file(source, uid, 16 * 1024 * 1024)
    if uid > 0:
        changes[Path("/etc/systemd/system/app-proxy-tun.service.d/session.conf")] = (
            f"[Unit]\nBindsTo=user@{uid}.service\nAfter=user@{uid}.service\n"
        ).encode()
    previous = {file: file.read_bytes() if file.exists() else None for file in changes}
    was_active = subprocess.run(["systemctl", "is-active", "--quiet", SERVICE]).returncode == 0
    try:
        for file, data in changes.items():
            atomic(file, data)
        run("/usr/bin/sing-box", "check", "-c", str(DIRECTORY / "system.json"))
        run("systemctl", "daemon-reload")
        run("systemctl", "restart", SERVICE)
        for _ in range(20):
            active = subprocess.run(["systemctl", "is-active", "--quiet", SERVICE]).returncode == 0
            link = subprocess.run(["ip", "link", "show", "omapp0"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
            if active and link:
                return
            time.sleep(.25)
        raise ValueError("The TUN interface did not become ready.")
    except BaseException:
        for file, data in previous.items():
            if data is None:
                file.unlink(missing_ok=True)
            else:
                atomic(file, data)
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
        if was_active:
            subprocess.run(["systemctl", "restart", SERVICE], capture_output=True)
        else:
            subprocess.run(["systemctl", "stop", SERVICE], capture_output=True)
        raise


def main():
    if os.geteuid() != 0:
        raise ValueError("Administrator authentication is required.")
    # Use only the system PATH, regardless of the graphical caller's environment.
    os.environ["PATH"] = "/usr/sbin:/usr/bin"
    uid = int(os.environ.get("PKEXEC_UID", os.environ.get("SUDO_UID", "0")))
    action = sys.argv[1]
    if action == "off":
        run("systemctl", "stop", SERVICE)
    elif action == "apply":
        apply(sys.argv[2], uid)
    else:
        raise ValueError("Unknown privileged operation.")


if __name__ == "__main__":
    try:
        main()
        print(json.dumps({"ok": True}))
    except Exception:
        print(json.dumps({"ok": False, "error": "TUN could not be applied. Previous configuration was restored."}))
        sys.exit(1)
