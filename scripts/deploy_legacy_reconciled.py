#!/usr/bin/env python3
"""Publish reconciled legacy runtime only; never replace the native Rust package."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[1] / "omarchy-plugin"
FILES = ("application_probes.py", "application_probe_store.py", "BarWidget.qml",
         "GroupTree.qml", "proxyctl", "launch_environment.py", "engine_runtime.py",
         "routing_policy.py", "probe_store.py", "throne_import.py")
LIVE = Path.home() / ".config/omarchy/plugins/jamasb.app-proxy"
BASE = Path.home() / ".local/state/roxiproxy/deployments"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def command(*args, timeout=30):
    return subprocess.check_output(args, text=True, timeout=timeout).strip()


def snapshot():
    config = Path.home() / ".config/omarchy-app-proxy"
    paths = [p for p in config.rglob("*") if p.is_file() and not p.name.endswith(".lock") and p.name != "lock"]
    paths += [p for p in (Path.home() / ".local/share/applications").glob("*.desktop")
              if "jamasb.app-proxy/proxyctl" in p.read_text(errors="replace")]
    return {str(p): digest(p) for p in paths}


def services():
    units = command("systemctl", "--user", "list-units", "omarchy-app-proxy-*.service",
                    "--state=running", "--no-legend", "--plain", "--no-pager")
    result = {}
    for line in units.splitlines():
        unit = line.split()[0]
        result[unit] = command("systemctl", "--user", "show", unit, "-p", "MainPID", "-p", "ActiveState")
    result["tun"] = command("systemctl", "show", "app-proxy-tun.service", "-p", "MainPID", "-p", "ActiveState")
    return result


def publish(source, target):
    assert not target.is_symlink(), target
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as handle:
        temp = Path(handle.name)
    try:
        shutil.copy2(source, temp)
        os.replace(temp, target)
    finally:
        temp.unlink(missing_ok=True)


def rollback(root):
    manifest = json.loads((root / "manifest.json").read_text())
    for name in FILES:
        path = LIVE / name
        if digest(path) != manifest["published"][name]:
            raise RuntimeError(f"Installed file changed since deployment: {name}; manual review required")
    for name in FILES:
        path = LIVE / name
        backup = root / "backup" / name
        if backup.exists():
            publish(backup, path)
        else:
            path.unlink(missing_ok=True)
    command("omarchy-restart-shell", timeout=45)
    print("Rollback completed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consent", action="store_true")
    parser.add_argument("--rollback", type=Path)
    args = parser.parse_args()
    if args.rollback:
        if not args.consent:
            parser.error("--consent required")
        rollback(args.rollback.resolve())
        return
    if not args.consent:
        print("Would replace legacy files only:", ", ".join(FILES))
        return
    if LIVE.is_symlink() or not LIVE.is_dir():
        raise RuntimeError("Expected installed plugin directory, not symlink")
    BASE.mkdir(parents=True, mode=0o700, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="legacy-reconciled-", dir=BASE))
    backup = root / "backup"
    backup.mkdir(mode=0o700)
    before, running = snapshot(), services()
    old = {name: digest(LIVE / name) for name in FILES}
    new = {name: digest(SOURCE / name) for name in FILES}
    for name in FILES:
        assert new[name] and not (LIVE / name).is_symlink(), name
        if old[name]:
            shutil.copy2(LIVE / name, backup / name)
    (root / "manifest.json").write_text(json.dumps({"original": old, "published": new}, indent=2))
    (root / "before.json").write_text(json.dumps(before))
    (root / "services.json").write_text(json.dumps(running))
    print("Backup:", root, flush=True)
    touched = []
    try:
        for name in FILES:
            if digest(LIVE / name) != old[name]:
                raise RuntimeError(f"Concurrent installed edit: {name}")
            publish(SOURCE / name, LIVE / name)
            touched.append(name)
        command("omarchy-plugin-validate", str(LIVE))
        command("omarchy-restart-shell", timeout=45)
        assert command("omarchy-shell", "shell", "ping") == "ok"
        for name in FILES:
            assert digest(LIVE / name) == new[name]
        result = json.loads(command(str(LIVE / "proxyctl"), "list", timeout=35))
        assert result["ok"] and result["engineRuntime"]["known"]
        assert all("routing" in app for app in result["apps"])
        assert isinstance(result.get("lastAppProbes"), dict), "Application probe inventory unavailable"
        assert snapshot() == before, "User state or launcher changed"
        assert services() == running, "Service state/PID changed"
        print("Installed legacy file parity:", len(FILES), flush=True)
        print("User config/launchers unchanged:", len(before), flush=True)
        print("Services unchanged (including PIDs):", len(running), flush=True)
        print("Profiles:", len(result["profiles"]), "Apps:", len(result["apps"]),
              "Profile probes:", len(result["lastProbes"]),
              "Application probes:", len(result["lastAppProbes"]), flush=True)
        for app in result["apps"]:
            print("Route:", app["label"], app["routing"]["configuredMode"],
                  app["routing"]["effectiveMode"], app["routing"]["policySource"], flush=True)
        print("TUN active:", result["tunStatus"]["active"], flush=True)
        print("DEPLOYMENT PASS", flush=True)
    except BaseException:
        for name in reversed(touched):
            if digest(LIVE / name) != new[name]:
                print("Concurrent edit; manual rollback required:", name, flush=True)
                continue
            if old[name]:
                publish(backup / name, LIVE / name)
            else:
                (LIVE / name).unlink(missing_ok=True)
        subprocess.run(["omarchy-restart-shell"], timeout=45, check=False)
        raise


if __name__ == "__main__":
    main()
