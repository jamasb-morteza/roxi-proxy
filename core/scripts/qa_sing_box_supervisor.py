"""Opt-in Arch Linux QA: actual local sing-box under a private network namespace.

Uses a test-only signer and the system package snapshot, not an upstream release
certificate. No production config, installation, service or network mutation.
"""
import json
from pathlib import Path
import subprocess
import tempfile

CORE = Path(__file__).resolve().parents[1]


def main():
    result = subprocess.run(
        ["cargo", "test", "--locked", "--offline", "-p", "roxiproxy-daemon",
         "--test", "instance_supervisor", "--no-run", "--message-format=json"],
        cwd=CORE, check=True, stdout=subprocess.PIPE, text=True, timeout=180,
    )
    binaries = [
        row["executable"] for row in map(json.loads, result.stdout.splitlines())
        if row.get("reason") == "compiler-artifact"
        and row.get("target", {}).get("name") == "instance_supervisor"
        and row.get("executable")
    ]
    assert len(binaries) == 1
    binary = Path(binaries[0]).resolve()
    target = CORE / "target"
    assert binary.is_relative_to(target), "requires default workspace target directory"
    assert Path("/usr/bin/sing-box").is_file(), "local sing-box package required"
    with tempfile.TemporaryDirectory(prefix="roxiproxy-singbox-isolated-") as directory:
        qa = Path(directory)
        qa.chmod(0o700)
        # Synthetic root: host root ownership maps to nobody in the user namespace,
        # so binding host / would correctly fail the installer's ownership guard.
        subprocess.run(
            ["bwrap", "--unshare-net", "--ro-bind", "/usr", "/usr",
             "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
             "--proc", "/proc", "--dev", "/dev",
             "--ro-bind", str(target), str(target),
             "--bind", str(qa), "/qa", "--setenv", "TMPDIR", "/qa",
             "--chdir", "/qa", "--die-with-parent", "--",
             str(binary), "--exact", "actual_sing_box_local_listeners",
             "--ignored", "--nocapture"],
            check=True, timeout=60,
        )


if __name__ == "__main__":
    main()
