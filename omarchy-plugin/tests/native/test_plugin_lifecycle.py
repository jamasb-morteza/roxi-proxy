"""Opt-in real Omarchy CLI add/enable/list/remove using the actual registry.

The isolated test host is minimal, not the full Wayland shell. A disposable
bare Git fixture with detached HEAD supplies a plugin-root package. No branch
or worktree is created in the RoxiProxy repository.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

PLUGIN = Path(__file__).resolve().parents[2]
REPO = PLUGIN.parent
MOUNT = "/tmp/roxiproxy-registry"
ID = "jamasb.app-proxy"


def command(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def inner(root):
    shell = root / "host/shell/shell.qml"
    log = root / "shell.log"
    with log.open("w") as stream:
        process = subprocess.Popen(["quickshell", "--no-color", "-p", str(shell)],
                                   stdout=stream, stderr=subprocess.STDOUT)
        try:
            def listed():
                p = subprocess.run(["omarchy-plugin-list", "--json"], capture_output=True, text=True, timeout=5)
                if p.returncode != 0:
                    return None
                return json.loads(p.stdout)

            def until(predicate):
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    assert process.poll() is None, log.read_text()
                    rows = listed()
                    if rows is not None and predicate(rows):
                        return rows
                    time.sleep(.1)
                raise AssertionError(log.read_text())

            until(lambda rows: rows == [])
            repo = str(root / "package.git")
            target = Path(os.environ["HOME"]) / ".config/omarchy/plugins" / ID
            command("omarchy-plugin-add", repo, "--enable", "--section", "right", "--yes", timeout=15)
            until(lambda rows: any(p["id"] == ID and p["enabled"] for p in rows))
            assert (target / "manifest.json").is_file()
            assert (target / "bin/roxiproxy-bootstrap").is_file()
            manifest = json.loads((target / "manifest.json").read_text())
            assert "bar-widget" in manifest["kinds"] and "panel" in manifest["kinds"]
            assert manifest["entryPoints"]["panel"] == "native/views/LaunchRecoveryPanel.qml"
            assert (target / manifest["entryPoints"]["panel"]).is_file()
            command("omarchy-plugin-validate", str(target), timeout=5)
            print("Actual add, manifest validation, registry discovery and enable: PASS", flush=True)
            duplicate = subprocess.run(["omarchy-plugin-add", repo, "--yes"], capture_output=True, text=True, timeout=15)
            assert duplicate.returncode != 0 and target.is_dir()
            print("Actual duplicate add rejected: PASS", flush=True)
            command("omarchy-plugin-remove", ID, "--yes", timeout=15)
            until(lambda rows: all(p["id"] != ID for p in rows))
            assert not target.exists()
            print("Actual remove and registry rescan: PASS", flush=True)
            assert not (Path(os.environ["HOME"]) / ".local/share/roxiproxy").exists()
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main():
    with tempfile.TemporaryDirectory(prefix="roxiproxy-registry-") as directory:
        root = Path(directory)
        (root / "home").mkdir()
        (root / "runtime").mkdir(mode=0o700)
        package = root / "package"
        package.mkdir()
        # The committed plugin tree is the root of the disposable package, not the source monorepo.
        archive = subprocess.check_output(["git", "archive", "HEAD:omarchy-plugin"], cwd=REPO)
        subprocess.run(["tar", "-xf", "-", "-C", str(package)], input=archive, check=True)
        (package / "bin").mkdir()
        shutil.copy2(REPO / "core/target/debug/roxiproxy-bootstrap", package / "bin/roxiproxy-bootstrap")
        command("omarchy-plugin-validate", str(package))
        gitdir = root / "package.git"
        command("git", "init", "--bare", "--quiet", str(gitdir))
        git = ["git", "--git-dir", str(gitdir), "--work-tree", str(package)]
        env = os.environ | {"GIT_AUTHOR_NAME": "RoxiProxy QA", "GIT_AUTHOR_EMAIL": "qa@example.invalid",
                            "GIT_COMMITTER_NAME": "RoxiProxy QA", "GIT_COMMITTER_EMAIL": "qa@example.invalid"}
        command(*git, "add", "-f", ".", cwd=package, env=env)
        tree = subprocess.check_output([*git, "write-tree"], cwd=package, env=env, text=True).strip()
        commit = subprocess.check_output([*git, "commit-tree", tree, "-m", "Isolated plugin package fixture"],
                                         env=env, text=True).strip()
        command(*git, "update-ref", "--no-deref", "HEAD", commit, env=env)
        assert not subprocess.check_output([*git, "for-each-ref", "refs/heads"], text=True).strip()
        host = root / "host/shell"
        host.mkdir(parents=True)
        (host / "plugins").mkdir()
        shutil.copyfile(Path(__file__).with_name("registry_shell.qml"), host / "shell.qml")
        for name in ("Commons", "Ui", "services"):
            (host / name).symlink_to(Path("/usr/share/omarchy/shell") / name, target_is_directory=True)
        shutil.copyfile(__file__, root / "run.py")
        cmd = ["bwrap", "--perms", "0755", "--tmpfs", "/", "--ro-bind", "/usr", "/usr",
               "--ro-bind", "/etc", "/etc", "--symlink", "usr/bin", "/bin",
               "--symlink", "usr/bin", "/sbin", "--symlink", "usr/lib", "/lib",
               "--symlink", "usr/lib", "/lib64", "--dev", "/dev", "--proc", "/proc",
               "--tmpfs", "/run", "--perms", "0700", "--tmpfs", "/tmp",
               "--bind", str(root), MOUNT, "--unshare-net", "--unshare-pid", "--die-with-parent",
               "--clearenv", "--setenv", "HOME", MOUNT + "/home",
               "--setenv", "XDG_RUNTIME_DIR", MOUNT + "/runtime",
               "--setenv", "QT_QPA_PLATFORM", "offscreen", "--setenv", "WAYLAND_DISPLAY", "roxiproxy-qa",
               "--setenv", "OMARCHY_PATH", MOUNT + "/host",
               "--setenv", "PATH", "/usr/share/omarchy/bin:/usr/bin:/bin",
               "--chdir", MOUNT, "/usr/bin/python3", MOUNT + "/run.py", "--inner"]
        try:
            command(*cmd, timeout=70)
        except subprocess.CalledProcessError:
            if (root / "shell.log").exists():
                print((root / "shell.log").read_text())
            raise


if __name__ == "__main__":
    if "--inner" in sys.argv:
        inner(Path(MOUNT))
    else:
        main()
