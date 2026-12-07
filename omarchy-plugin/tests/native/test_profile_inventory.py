"""Isolated native inventory tests: real missing store plus controlled UI fixtures."""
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
                            env=env | {"ROXI_PROFILE_EXPECT": expected},
                            capture_output=True, text=True, timeout=45)
    output = result.stdout + result.stderr
    assert result.returncode == 0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output, output
    print(next(line for line in output.splitlines() if "ROXI_PASS" in line), flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="roxiproxy-profile-ui-") as directory:
        root = Path(directory)
        home = root / "home"
        runtime = root / "runtime"
        home.mkdir()
        runtime.mkdir(mode=0o700)
        shell = root / "profile_inventory_shell.qml"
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
            check(env, shell, "missing")
            assert not (home / ".local/share/roxiproxy").exists()
        finally:
            daemon.terminate()
            daemon.communicate(timeout=5)
        assert daemon.returncode == 0
        cli.unlink()
        rows = [{"id": f"{i:032x}", "revision": 1, "label": f"QA profile {i}",
                 "engine": "native", "protocol": "socks5", "transport": "tcp",
                 "security": "none", "has_credential": True} for i in range(1, 27)]
        def response(profiles, cursor):
            return json.dumps({"schema_version": 1, "ok": True, "error": None,
                               "data": {"profiles": profiles, "next_after": cursor}})
        # Stub strictly checks exact command and cursor; never used in installed plugin.
        first = response(rows[:25], rows[24]["id"])
        second = response(rows[25:], None)
        import shlex
        cli.write_text("#!/bin/sh\n"
                       'test "$1 $2 $3 $4" = "profiles --limit 25 --json" || exit 3\n'
                       'if [ "$#" = 4 ]; then printf "%s" ' + shlex.quote(first) + '\n'
                       'elif [ "$#" = 6 ] && [ "$5" = "--after" ] && [ "$6" = "' + rows[24]["id"] + '" ]; then printf "%s" ' + shlex.quote(second) + '\n'
                       'else exit 3; fi\n')
        cli.chmod(0o700)
        check(env, shell, "pages")
        bad = rows[0] | {"credential": "not permitted in response"}
        cli.write_text("#!/bin/sh\nprintf '%s' " + shlex.quote(response([bad], None)) + "\n")
        cli.chmod(0o700)
        check(env, shell, "invalid")
        print("Profile inventory QML acceptance: PASS", flush=True)


if __name__ == "__main__":
    main()
