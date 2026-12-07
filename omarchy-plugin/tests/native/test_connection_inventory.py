"""Actual empty daemon + controlled lifecycle UI fixture; no route activation."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import shlex

PLUGIN = Path(__file__).resolve().parents[2]
BUILD = PLUGIN.parent / "core/target/debug"


def check(env, shell, expected):
    result = subprocess.run(["quickshell", "--no-color", "-p", str(shell)],
                            env=env | {"ROXI_CONNECTION_EXPECT": expected},
                            capture_output=True, text=True, timeout=45)
    output = result.stdout + result.stderr
    assert result.returncode == 0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output, output
    print(next(line for line in output.splitlines() if "ROXI_PASS" in line), flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="roxiproxy-connection-ui-") as directory:
        root = Path(directory)
        home = root / "home"
        runtime = root / "runtime"
        home.mkdir()
        runtime.mkdir(mode=0o700)
        shell = root / "connection_inventory_shell.qml"
        shutil.copyfile(Path(__file__).with_name(shell.name), shell)
        shutil.copytree(PLUGIN / "native", root / "native")
        host = Path("/usr/share/omarchy/shell")
        for component in ("Commons", "Ui", "services"):
            (root / component).symlink_to(host / component, target_is_directory=True)
        env = os.environ.copy()
        for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
            env.pop(key, None)
        env.update(HOME=str(home), XDG_RUNTIME_DIR=str(runtime), QT_QPA_PLATFORM="offscreen",
                   PATH="/usr/bin:/bin", XDG_CACHE_HOME=str(root / "cache"))
        cli = home / ".local/bin/roxiproxy"
        cli.parent.mkdir(parents=True)
        cli.symlink_to(BUILD / "roxiproxy")
        daemon = subprocess.Popen([str(BUILD / "roxiproxy-daemon")], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            until = time.monotonic() + 5
            while not (runtime / "roxiproxy/core.sock").exists():
                assert daemon.poll() is None and time.monotonic() < until
                time.sleep(.025)
            check(env, shell, "empty")
        finally:
            daemon.terminate()
            daemon.communicate(timeout=5)
        assert daemon.returncode == 0
        cli.unlink()
        identity = {"instance_id": "1"*32, "incarnation": "2"*32, "profile_id": "3"*32, "revision": 7}
        row = {"identity": identity, "engine": "openssh", "protocol": "ssh", "version": "system",
               "phase": "endpoint_verified", "listener_observed": True, "route_verified": False, "restarts": 0}
        def response(data):
            return shlex.quote(json.dumps({"schema_version": 1, "ok": True, "error": None, "data": data}))
        stop_args = ["stop-connection", identity["instance_id"], "--incarnation", identity["incarnation"],
                     "--profile-id", identity["profile_id"], "--revision", "7", "--consent", "--json"]
        marker = shlex.quote(str(root / "stopped"))
        cli.write_text("#!/bin/sh\n"
                       'if [ "$*" = "connections --json" ]; then\n'
                       f' if test -f {marker}; then printf "%s" {response([])}; else printf "%s" {response([row])}; fi\n'
                       f'elif [ "$*" = "{" ".join(stop_args)}" ]; then\n'
                       f' touch {marker}; printf "%s" {response({"state": "stop_accepted", "identity": identity})}\n'
                       'else exit 3; fi\n')
        cli.chmod(0o700)
        check(env, shell, "stop")
        assert (root / "stopped").exists()
        cli.write_text("#!/bin/sh\nprintf '%s' " + response([row | {"route_verified": True}]) + "\n")
        cli.chmod(0o700)
        check(env, shell, "invalid")
        print("Native connection lifecycle QML acceptance: PASS", flush=True)


if __name__ == "__main__":
    main()
