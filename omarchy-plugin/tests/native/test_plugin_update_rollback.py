"""Isolated bwrap lifecycle test for Omarchy plugin add, broken-update rejection, update, rollback, and remove."""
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
MOUNT = "/tmp/roxiproxy-update-rollback"
ID = "jamasb.app-proxy"

GIT_ENV = {
    "GIT_AUTHOR_NAME": "RoxiProxy QA",
    "GIT_AUTHOR_EMAIL": "qa@example.invalid",
    "GIT_COMMITTER_NAME": "RoxiProxy QA",
    "GIT_COMMITTER_EMAIL": "qa@example.invalid",
}


def run_cmd(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def commit_dir(gitdir: Path, worktree: Path, message: str, parent: str | None = None) -> tuple[str, str]:
    git = ["git", "--git-dir", str(gitdir), "--work-tree", str(worktree)]
    env = os.environ | GIT_ENV
    index_file = gitdir / "qa-index"
    if index_file.exists():
        index_file.unlink()
    env["GIT_INDEX_FILE"] = str(index_file)
    run_cmd(*git, "add", "-f", ".", cwd=worktree, env=env)
    tree = subprocess.check_output([*git, "write-tree"], cwd=worktree, env=env, text=True).strip()
    args = [*git, "commit-tree", tree, "-m", message]
    if parent:
        args.extend(["-p", parent])
    commit = subprocess.check_output(args, env=env, text=True).strip()
    run_cmd(*git, "update-ref", "--no-deref", "HEAD", commit, env=env)
    if index_file.exists():
        index_file.unlink()
    return commit, tree


def commit_tree(gitdir: Path, tree: str, message: str, parent: str) -> str:
    git = ["git", "--git-dir", str(gitdir)]
    env = os.environ | GIT_ENV
    commit = subprocess.check_output(
        [*git, "commit-tree", tree, "-p", parent, "-m", message],
        env=env,
        text=True,
    ).strip()
    run_cmd(*git, "update-ref", "--no-deref", "HEAD", commit, env=env)
    return commit


def inner(root: Path) -> None:
    shell = root / "host/shell/shell.qml"
    log = root / "shell.log"
    refs = json.loads((root / "refs.json").read_text(encoding="utf-8"))
    gitdir = root / "package.git"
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

            def verify_installed(expected_version: str, expected_tree_sha: str | None = None):
                manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
                assert manifest["version"] == expected_version, manifest
                res = run_cmd(
                    sys.executable,
                    str(root / "package_plugin_release.py"),
                    "verify",
                    "--package-dir",
                    str(target),
                    "--allow-git-dir",
                    "--require-omarchy-validate",
                    capture_output=True,
                    timeout=15,
                )
                info = json.loads(res.stdout)
                if expected_tree_sha is not None:
                    assert info["tree_sha256"] == expected_tree_sha, info

            until(lambda rows: rows == [])
            shared_core = Path(os.environ["HOME"]) / ".local/share/roxiproxy"
            shared_core.mkdir(parents=True)
            sentinel = shared_core / "shared-core-sentinel.txt"
            sentinel.write_text("keep-shared-core-data\n", encoding="utf-8")

            target = Path(os.environ["HOME"]) / ".config/omarchy/plugins" / ID

            # 1. Install v1.0.0
            run_cmd("git", "--git-dir", str(gitdir), "update-ref", "--no-deref", "HEAD", refs["v1_commit"])
            run_cmd("omarchy-plugin-add", str(gitdir), "--enable", "--section", "right", "--yes", timeout=15)
            until(lambda rows: any(p["id"] == ID and p["enabled"] for p in rows))
            verify_installed("1.0.0", refs["v1_tree_sha256"])
            print("Step 1 — install v1.0.0: PASS", flush=True)

            # 2. Reject broken incoming update; installed v1.0.0 stays intact.
            run_cmd("git", "--git-dir", str(gitdir), "update-ref", "--no-deref", "HEAD", refs["bad_commit"])
            broken = subprocess.run(
                ["omarchy-plugin-update", ID, "--yes"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert broken.returncode != 0, broken.stdout + broken.stderr
            verify_installed("1.0.0", refs["v1_tree_sha256"])
            print("Step 2 — reject broken update keeping v1.0.0 intact: PASS", flush=True)

            # 3. Valid fast-forward update v1.0.0 -> v1.1.0.
            run_cmd("git", "--git-dir", str(gitdir), "update-ref", "--no-deref", "HEAD", refs["v2_commit"])
            run_cmd("omarchy-plugin-update", ID, "--yes", timeout=15)
            verify_installed("1.1.0", refs["v2_tree_sha256"])
            print("Step 3 — update v1.0.0 -> v1.1.0: PASS", flush=True)

            # 4. Fast-forward rollback commit restoring exact v1.0.0 tree.
            run_cmd("git", "--git-dir", str(gitdir), "update-ref", "--no-deref", "HEAD", refs["rollback_commit"])
            run_cmd("omarchy-plugin-update", ID, "--yes", timeout=15)
            verify_installed("1.0.0", refs["v1_tree_sha256"])
            print("Step 4 — rollback v1.1.0 -> exact v1.0.0 tree: PASS", flush=True)

            # 5. Remove plugin; shared Core sentinel preserved.
            run_cmd("omarchy-plugin-remove", ID, "--yes", timeout=15)
            until(lambda rows: all(p["id"] != ID for p in rows))
            assert not target.exists()
            assert sentinel.read_text(encoding="utf-8") == "keep-shared-core-data\n"
            print("Step 5 — remove preserving shared Core sentinel: PASS", flush=True)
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

    with tempfile.TemporaryDirectory(prefix="roxiproxy-update-rollback-") as directory:
        root = Path(directory)
        pkg_v1 = root / "pkg_v1"
        run_cmd(
            sys.executable,
            str(PACKAGER),
            "stage",
            "--source-dir",
            str(PLUGIN),
            "--bootstrap-bin",
            str(bootstrap_bin),
            "--output",
            str(pkg_v1),
        )
        v1_meta = json.loads((pkg_v1 / "release-metadata.json").read_text(encoding="utf-8"))

        src_v2 = root / "src_v2"
        shutil.copytree(PLUGIN, src_v2, ignore=shutil.ignore_patterns("tests", "__pycache__", "*.pyc"))
        manifest_v2 = json.loads((src_v2 / "manifest.json").read_text(encoding="utf-8"))
        manifest_v2["version"] = "1.1.0"
        (src_v2 / "manifest.json").write_text(json.dumps(manifest_v2, indent=2) + "\n", encoding="utf-8")
        pkg_v2 = root / "pkg_v2"
        run_cmd(
            sys.executable,
            str(PACKAGER),
            "stage",
            "--source-dir",
            str(src_v2),
            "--bootstrap-bin",
            str(bootstrap_bin),
            "--output",
            str(pkg_v2),
        )
        v2_meta = json.loads((pkg_v2 / "release-metadata.json").read_text(encoding="utf-8"))

        pkg_bad = root / "pkg_bad"
        shutil.copytree(pkg_v1, pkg_bad)
        bad_manifest = json.loads((pkg_bad / "manifest.json").read_text(encoding="utf-8"))
        bad_manifest.pop("entryPoints", None)
        (pkg_bad / "manifest.json").write_text(json.dumps(bad_manifest, indent=2) + "\n", encoding="utf-8")

        gitdir = root / "package.git"
        run_cmd("git", "init", "--bare", "--quiet", str(gitdir))
        v1_commit, v1_tree = commit_dir(gitdir, pkg_v1, "Release 1.0.0")
        bad_commit, _ = commit_dir(gitdir, pkg_bad, "Broken release candidate", parent=v1_commit)
        v2_commit, _ = commit_dir(gitdir, pkg_v2, "Release 1.1.0", parent=v1_commit)
        rollback_commit = commit_tree(gitdir, v1_tree, "Rollback to 1.0.0", parent=v2_commit)

        (root / "refs.json").write_text(
            json.dumps(
                {
                    "v1_commit": v1_commit,
                    "v1_tree_sha256": v1_meta["tree_sha256"],
                    "bad_commit": bad_commit,
                    "v2_commit": v2_commit,
                    "v2_tree_sha256": v2_meta["tree_sha256"],
                    "rollback_commit": rollback_commit,
                }
            ),
            encoding="utf-8",
        )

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
            run_cmd(*bwrap_cmd, timeout=90)
        except subprocess.CalledProcessError:
            if (root / "shell.log").exists():
                print((root / "shell.log").read_text(encoding="utf-8"))
            raise


if __name__ == "__main__":
    if "--inner" in sys.argv:
        inner(Path(MOUNT))
    else:
        main()
