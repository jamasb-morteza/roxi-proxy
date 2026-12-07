"""Isolated UI acceptance: real daemon empty state and controlled mutation replies."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

PLUGIN = Path(__file__).resolve().parents[2]
BUILD = PLUGIN.parent / "core/target/debug"


def check(env, shell, expected):
    result = subprocess.run(["quickshell", "--no-color", "-p", str(shell)],
                            env=env | {"ROXI_DIAGNOSTIC_EXPECT": expected},
                            capture_output=True, text=True, timeout=45)
    output = result.stdout + result.stderr
    assert result.returncode == 0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output, output
    print(next(line for line in output.splitlines() if "ROXI_PASS" in line), flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="roxiproxy-diagnostics-ui-") as directory:
        root = Path(directory)
        home = root / "home"
        runtime = root / "runtime"
        home.mkdir()
        runtime.mkdir(mode=0o700)
        shell = root / "native_diagnostics_shell.qml"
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
            assert not (home / ".local/share/roxiproxy").exists()
        finally:
            daemon.terminate()
            daemon.communicate(timeout=5)
        assert daemon.returncode == 0
        cli.unlink()
        # Test-only executable strictly checks argv and maintains only synthetic
        # state. This is not a real positive route observation.
        id_ = "1" * 32
        incarnation = "2" * 32
        identity = {"instance_id": id_, "incarnation": incarnation, "profile_id": id_, "revision": 7}
        row = {"identity": identity, "protocol": "http", "target": {"host": "fixture.test", "port": 443},
               "draining": False, "listener_observed": True, "active_probes": 0, "active_relays": 0,
               "health": "unchecked", "status": None, "latency_ms": None, "age_ms": None,
               "error_code": None, "route_authorized": False}
        passed = row | {"health": "passed", "status": 204, "latency_ms": 8, "age_ms": 15}
        commands = {
            "start": ["native-diagnostic", "start", id_, "--profile-id", id_, "--revision", "7",
                      "--host", "fixture.test", "--port", "443", "--consent", "--json"],
            "probe": ["native-diagnostic", "probe", id_, "--incarnation", incarnation, "--profile-id", id_,
                      "--revision", "7", "--consent", "--json"],
            "stop": ["native-diagnostic", "stop", id_, "--incarnation", incarnation, "--profile-id", id_,
                     "--revision", "7", "--consent", "--json"],
        }
        marker = root / "fixture-state"
        cli.write_text("#!/usr/bin/python3\n" + f"""
import json,sys
from pathlib import Path
marker=Path({str(marker)!r})
state=marker.read_text() if marker.exists() else "empty"
identity={identity!r}
row={row!r}
passed={passed!r}
commands={commands!r}
argv=sys.argv[1:]
if argv==["native-diagnostic","list","--json"]:
    data=[] if state in ("empty","stopped") else [row if state=="prepared" else passed]
elif argv==commands["start"] and state=="empty":
    marker.write_text("prepared");data=row
elif argv==commands["probe"] and state=="prepared":
    marker.write_text("passed");data={{"identity":identity,"state":"probe_accepted"}}
elif argv==commands["stop"] and state=="passed":
    marker.write_text("stopped");data={{"identity":identity,"state":"stop_accepted"}}
else:
    sys.exit(3)
print(json.dumps({{"schema_version":1,"ok":True,"error":None,"data":data}}))
""")
        cli.chmod(0o700)
        check(env, shell, "actions")
        assert marker.read_text() == "stopped"
        import shlex
        bad = json.dumps({"schema_version": 1, "ok": True, "error": None,
                          "data": [passed | {"route_authorized": True}]})
        cli.write_text("#!/bin/sh\nprintf '%s' " + shlex.quote(bad) + "\n")
        cli.chmod(0o700)
        check(env, shell, "invalid")
        print("Native diagnostic QML acceptance: PASS", flush=True)


if __name__ == "__main__":
    main()
