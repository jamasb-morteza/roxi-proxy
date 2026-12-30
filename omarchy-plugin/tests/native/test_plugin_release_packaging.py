"""Isolated reproducibility, negative security, and Git lifecycle tests for plugin release packaging."""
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
PACKAGER = REPO / "scripts/package_plugin_release.py"
MOUNT = "/tmp/roxiproxy-release-lifecycle"
ID = "jamasb.app-proxy"


def run_cmd(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def inner(root: Path) -> None:
    shell = root / "host/shell/shell.qml"
    log = root / "shell.log"
    with log.open("w", encoding="utf-8") as stream:
        process = subprocess.Popen(
            ["quickshell", "--no-color", "-p", str(shell)],
            stdout=stream,
            stderr=subprocess.STDOUT,
        )
        try:
            def listed():
                proc = subprocess.run(
                    ["omarchy-plugin-list", "--json"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                return json.loads(proc.stdout) if proc.returncode == 0 else None

            def until(predicate):
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    assert process.poll() is None, log.read_text(encoding="utf-8")
                    rows = listed()
                    if rows is not None and predicate(rows):
                        return rows
                    time.sleep(0.1)
                raise AssertionError(log.read_text(encoding="utf-8"))

            until(lambda rows: rows == [])
            shared_core = Path(os.environ["HOME"]) / ".local/share/roxiproxy"
            shared_core.mkdir(parents=True)
            sentinel = shared_core / "shared-core-sentinel.txt"
            sentinel.write_text("keep-shared-core-data\n", encoding="utf-8")

            repo = str(root / "package.git")
            target = Path(os.environ["HOME"]) / ".config/omarchy/plugins" / ID
            run_cmd("omarchy-plugin-add", repo, "--enable", "--section", "right", "--yes", timeout=15)
            until(lambda rows: any(p["id"] == ID and p["enabled"] for p in rows))
            run_cmd(
                sys.executable,
                str(root / "package_plugin_release.py"),
                "verify",
                "--package-dir",
                str(target),
                "--allow-git-dir",
                "--require-omarchy-validate",
                timeout=15,
            )
            assert (target / "bin/roxiproxy-bootstrap").is_file()
            run_cmd("omarchy-plugin-remove", ID, "--yes", timeout=15)
            until(lambda rows: all(p["id"] != ID for p in rows))
            assert not target.exists()
            assert sentinel.read_text(encoding="utf-8") == "keep-shared-core-data\n"
            print("Isolated Git add/verify/remove preserving shared Core sentinel: PASS", flush=True)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main() -> None:
    bootstrap_bin = REPO / "core/target/debug/roxiproxy-bootstrap"
    assert bootstrap_bin.is_file(), f"missing built bootstrap binary: {bootstrap_bin}"

    with tempfile.TemporaryDirectory(prefix="roxiproxy-plugin-release-") as directory:
        root = Path(directory)
        pkg_a = root / "pkg_a"
        pkg_b = root / "pkg_b"
        stage_args = [
            sys.executable,
            str(PACKAGER),
            "stage",
            "--source-dir",
            str(PLUGIN),
            "--bootstrap-bin",
            str(bootstrap_bin),
        ]
        run_cmd(*stage_args, "--output", str(pkg_a))
        run_cmd(*stage_args, "--output", str(pkg_b))

        sums_a = (pkg_a / "SHA256SUMS").read_bytes()
        sums_b = (pkg_b / "SHA256SUMS").read_bytes()
        meta_a = (pkg_a / "release-metadata.json").read_bytes()
        meta_b = (pkg_b / "release-metadata.json").read_bytes()
        assert sums_a == sums_b, "SHA256SUMS differed between identical builds"
        assert meta_a == meta_b, "release-metadata.json differed between identical builds"
        assert not (pkg_a / "tests").exists()
        assert not any(p.name in ("__pycache__", "state.json") or p.suffix == ".pyc" for p in pkg_a.rglob("*"))
        assert not any(p.is_symlink() for p in pkg_a.rglob("*"))
        print("Reproducible double-stage digests: PASS", flush=True)

        run_cmd(
            sys.executable,
            str(PACKAGER),
            "verify",
            "--package-dir",
            str(pkg_a),
            "--require-omarchy-validate",
        )
        print("Clean package verification + omarchy-plugin-validate: PASS", flush=True)

        # Negative test: tampered file byte rejected.
        tampered = root / "tampered"
        shutil.copytree(pkg_a, tampered)
        widget = tampered / "BarWidget.qml"
        widget.write_bytes(widget.read_bytes() + b"\n// tamper\n")
        assert subprocess.run(
            [sys.executable, str(PACKAGER), "verify", "--package-dir", str(tampered)],
            capture_output=True,
        ).returncode != 0

        # Negative test: unlisted private file rejected.
        for bad_name in ("state.json", "secret.key"):
            unlisted = root / f"unlisted-{bad_name}"
            shutil.copytree(pkg_a, unlisted)
            (unlisted / bad_name).write_text("sensitive", encoding="utf-8")
            assert subprocess.run(
                [sys.executable, str(PACKAGER), "verify", "--package-dir", str(unlisted)],
                capture_output=True,
            ).returncode != 0

        # Negative test: symlink rejected.
        linked = root / "linked"
        shutil.copytree(pkg_a, linked)
        (linked / "evil-link").symlink_to("/etc/passwd")
        assert subprocess.run(
            [sys.executable, str(PACKAGER), "verify", "--package-dir", str(linked)],
            capture_output=True,
        ).returncode != 0

        # Negative + exclusion test: private files in temp source copy.
        dirty_src = root / "dirty_src"
        shutil.copytree(PLUGIN, dirty_src, ignore=shutil.ignore_patterns("tests", "__pycache__", "*.pyc"))
        (dirty_src / "state.json").write_text("{}", encoding="utf-8")
        (dirty_src / "launch_environment.py.backup-test").write_text("bak", encoding="utf-8")
        filtered_out = root / "filtered_out"
        run_cmd(
            sys.executable,
            str(PACKAGER),
            "stage",
            "--source-dir",
            str(dirty_src),
            "--output",
            str(filtered_out),
        )
        assert not (filtered_out / "state.json").exists()
        assert not (filtered_out / "launch_environment.py.backup-test").exists()
        assert subprocess.run(
            [
                sys.executable,
                str(PACKAGER),
                "stage",
                "--source-dir",
                str(dirty_src),
                "--strict-source",
                "--output",
                str(root / "strict_out"),
            ],
            capture_output=True,
        ).returncode != 0
        print("Negative tamper/private/symlink/strict-source checks: PASS", flush=True)

        # Isolated real bwrap + omarchy-plugin-add/verify/remove lifecycle check.
        gitdir = root / "package.git"
        run_cmd("git", "init", "--bare", "--quiet", str(gitdir))
        git = ["git", "--git-dir", str(gitdir), "--work-tree", str(pkg_a)]
        git_env = os.environ | {
            "GIT_AUTHOR_NAME": "RoxiProxy QA",
            "GIT_AUTHOR_EMAIL": "qa@example.invalid",
            "GIT_COMMITTER_NAME": "RoxiProxy QA",
            "GIT_COMMITTER_EMAIL": "qa@example.invalid",
        }
        run_cmd(*git, "add", "-f", ".", cwd=pkg_a, env=git_env)
        tree = subprocess.check_output([*git, "write-tree"], cwd=pkg_a, env=git_env, text=True).strip()
        commit = subprocess.check_output(
            [*git, "commit-tree", tree, "-m", "Reproducible plugin release fixture"],
            env=git_env,
            text=True,
        ).strip()
        run_cmd(*git, "update-ref", "--no-deref", "HEAD", commit, env=git_env)

        (root / "home").mkdir()
        (root / "runtime").mkdir(mode=0o700)
        host = root / "host/shell"
        host.mkdir(parents=True)
        (host / "plugins").mkdir()
        shutil.copyfile(Path(__file__).with_name("registry_shell.qml"), host / "shell.qml")
        for name in ("Commons", "Ui", "services"):
            (host / name).symlink_to(Path("/usr/share/omarchy/shell") / name, target_is_directory=True)
        shutil.copyfile(__file__, root / "run.py")
        shutil.copyfile(PACKAGER, root / "package_plugin_release.py")

        bwrap_cmd = [
            "bwrap",
            "--perms", "0755",
            "--tmpfs", "/",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/etc", "/etc",
            "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/bin", "/sbin",
            "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib", "/lib64",
            "--dev", "/dev",
            "--proc", "/proc",
            "--tmpfs", "/run",
            "--perms", "0700",
            "--tmpfs", "/tmp",
            "--bind", str(root), MOUNT,
            "--unshare-net", "--unshare-pid", "--die-with-parent",
            "--clearenv",
            "--setenv", "HOME", MOUNT + "/home",
            "--setenv", "XDG_RUNTIME_DIR", MOUNT + "/runtime",
            "--setenv", "QT_QPA_PLATFORM", "offscreen",
            "--setenv", "WAYLAND_DISPLAY", "roxiproxy-qa",
            "--setenv", "OMARCHY_PATH", MOUNT + "/host",
            "--setenv", "PATH", "/usr/share/omarchy/bin:/usr/bin:/bin",
            "--chdir", MOUNT,
            "/usr/bin/python3", MOUNT + "/run.py", "--inner",
        ]
        try:
            run_cmd(*bwrap_cmd, timeout=70)
        except subprocess.CalledProcessError:
            if (root / "shell.log").exists():
                print((root / "shell.log").read_text(encoding="utf-8"))
            raise


if __name__ == "__main__":
    if "--inner" in sys.argv:
        inner(Path(MOUNT))
    else:
        main()
