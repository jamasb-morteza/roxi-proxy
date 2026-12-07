"""Opt-in real signed QML -> Bootstrap install with deliberately unavailable systemd.

Runs in a bubblewrap namespace with private /run, /tmp, network and PID space.
The actual active user's service manager must never be reached. This is a
partial-install/failure acceptance, not a successful managed-service test.
Pass --reload to exit at the observed signed file publication phase and
check authoritative status in a separate fresh Quickshell process.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

PLUGIN = Path(__file__).resolve().parents[2]
CORE = PLUGIN.parent / "core"
BUILD = CORE / "target/debug"
PIN_NAMES = ("ROXIPROXY_RELEASE_PUBLIC_KEY", "ROXIPROXY_RELEASE_VERSION", "ROXIPROXY_RELEASE_HTTPS_BASE")


def main(reload_shell=False):
    clean_env = {k: v for k, v in os.environ.items() if k not in PIN_NAMES}
    cargo = ["cargo", "build", "--locked", "--offline", "-p", "roxiproxy-installer", "--bin", "roxiproxy-bootstrap"]
    with tempfile.TemporaryDirectory(prefix="roxiproxy-real-qml-") as directory:
        root = Path(directory)
        home = root / "home"
        runtime = root / "runtime"
        home.mkdir()
        runtime.mkdir(mode=0o700)
        payload = root / "payload"
        payload.mkdir()
        bin_dir = root / "bin"
        bin_dir.mkdir()
        shutil.copytree(PLUGIN / "native", root / "native")
        shutil.copyfile(Path(__file__).with_name("reload_install_shell.qml" if reload_shell else "real_install_shell.qml"), root / "shell.qml")
        for name in ("Commons", "Ui", "services"):
            (root / name).symlink_to(Path("/usr/share/omarchy/shell") / name, target_is_directory=True)
        key = root / "test-private.pem"
        pub = root / "public.der"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True)
        subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(pub)], check=True)
        raw = pub.read_bytes()
        assert len(raw) == 44 and raw[:12].hex() == "302a300506032b6570032100"
        public = raw[12:]
        artifacts = []
        for name in ("roxiproxy", "roxiproxy-daemon"):
            shutil.copyfile(BUILD / name, payload / name)
            data = (payload / name).read_bytes()
            artifacts.append(dict(name=name, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
        manifest = dict(schema_version=1, product="RoxiProxy", version="0.1.0", key_id=hashlib.sha256(public).hexdigest(),
                        target="linux-x86_64", ipc_min=1, ipc_max=2, artifacts=artifacts)
        (payload / "release.json").write_text(json.dumps(manifest, separators=(",", ":")))
        sig = root / "sig.bin"
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(payload / "release.json"), "-out", str(sig)], check=True)
        (payload / "release.sig").write_text(sig.read_bytes().hex())
        key.unlink()
        pinned = clean_env | {"ROXIPROXY_RELEASE_PUBLIC_KEY": public.hex(), "ROXIPROXY_RELEASE_VERSION": "0.1.0"}
        try:
            subprocess.run(cargo, cwd=CORE, env=pinned, check=True)
            shutil.copy2(BUILD / "roxiproxy-bootstrap", bin_dir / "roxiproxy-bootstrap")
        finally:
            subprocess.run(cargo, cwd=CORE, env=clean_env, check=True)
        # No shell/session bus or host runtime socket is visible to the child.
        mount = "/tmp/roxiproxy-acceptance"
        cmd = ["bwrap", "--perms", "0755", "--tmpfs", "/", "--ro-bind", "/usr", "/usr",
               "--ro-bind", "/etc", "/etc", "--symlink", "usr/bin", "/bin",
               "--symlink", "usr/bin", "/sbin", "--symlink", "usr/lib", "/lib",
               "--symlink", "usr/lib", "/lib64", "--dev", "/dev", "--proc", "/proc",
               "--tmpfs", "/run", "--perms", "0700", "--tmpfs", "/tmp", "--bind", str(root), mount,
               "--unshare-net", "--unshare-pid", "--die-with-parent", "--clearenv",
               "--setenv", "HOME", mount + "/home", "--setenv", "XDG_RUNTIME_DIR", mount + "/runtime",
               "--setenv", "QT_QPA_PLATFORM", "offscreen", "--setenv", "PATH", "/usr/bin:/bin",
               "--chdir", mount, "/usr/bin/quickshell", "--no-color", "-p", mount + "/shell.qml"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=100)
        output = result.stdout + result.stderr
        marker = "ROXI_PASS exit at observed signed file publication" if reload_shell else "ROXI_PASS real install"
        assert result.returncode == 0 and marker in output and "ROXI_FAIL" not in output, output
        print(next(line for line in output.splitlines() if marker in line), flush=True)
        if reload_shell:
            # Fresh Quickshell process and namespace, same persistent HOME, no prior UI state.
            executable = cmd.index("/usr/bin/quickshell")
            reopen = cmd[:executable] + ["--setenv", "ROXI_TEST_REOPEN", "1"] + cmd[executable:]
            result = subprocess.run(reopen, capture_output=True, text=True, timeout=100)
            output = result.stdout + result.stderr
            assert result.returncode == 0 and "ROXI_PASS fresh shell" in output and "ROXI_FAIL" not in output, output
            print(next(line for line in output.splitlines() if "ROXI_PASS fresh shell" in line), flush=True)
        data = home / ".local/share/roxiproxy"
        assert (data / "current").readlink() == Path("versions/0.1.0")
        for artifact in artifacts:
            installed = data / "versions/0.1.0" / artifact["name"]
            assert hashlib.sha256(installed.read_bytes()).hexdigest() == artifact["sha256"]
            assert (home / ".local/bin" / artifact["name"]).is_symlink()
        history_path = home / ".local/state/roxiproxy/installer-history/operations.json"
        history = json.loads(history_path.read_text())
        assert history_path.stat().st_mode & 0o777 == 0o600
        record = history["records"][0]
        assert history["schema_version"] == 1 and record["kind"] == "install"
        assert any(p["stage"] == "installed" for p in record["phases"])
        assert record["outcome"] in (("unfinished", "failed") if reload_shell else ("failed",))
        print("Durable operation history:", record["id"], record["outcome"], flush=True)
        assert not (runtime / "roxiproxy/core.sock").exists()
        print("Real signed files verified, unavailable manager handled, no host service access: PASS")


if __name__ == "__main__":
    main(reload_shell="--reload" in sys.argv)
