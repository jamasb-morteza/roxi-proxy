#!/usr/bin/env python3
"""Deterministic staging and verification for installable Omarchy plugin roots."""
import argparse
import fnmatch
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

EXCLUDED_DIR_NAMES = ("tests", "__pycache__", ".git")
EXCLUDED_EXACT_NAMES = (".DS_Store", "state.json", "probes.json")
PRIVATE_EXACT_NAMES = ("state.json", "probes.json")
PRIVATE_PATTERNS = (
    "*.backup*",
    "*.bak",
    "*.orig",
    "*.sqlite*",
    "*.db",
    "*.key",
    "*.pem",
    "credentials*",
    "*.log",
)
DEV_ARTIFACT_PATTERNS = ("*.pyc", "*.pyo")
EXCLUDED_PATTERNS = DEV_ARTIFACT_PATTERNS + PRIVATE_PATTERNS
EXECUTABLE_RELPATHS = frozenset(("proxyctl", "setup-tun.sh", "bin/roxiproxy-bootstrap"))
GENERATED_FILES = frozenset(("SHA256SUMS", "release-metadata.json"))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_private_relpath(rel_posix: str) -> bool:
    name = PurePosixPath(rel_posix).name
    if name in PRIVATE_EXACT_NAMES:
        return True
    return any(fnmatch.fnmatch(name, pattern) for pattern in PRIVATE_PATTERNS)


def is_excluded_relpath(rel_posix: str, allow_git_dir: bool = False) -> bool:
    parts = PurePosixPath(rel_posix).parts
    for part in parts[:-1]:
        if part == ".git" and allow_git_dir:
            return False
        if part in EXCLUDED_DIR_NAMES:
            return True
    name = parts[-1]
    if name in EXCLUDED_DIR_NAMES and not (name == ".git" and allow_git_dir):
        return True
    if name in EXCLUDED_EXACT_NAMES:
        return True
    return any(fnmatch.fnmatch(name, pattern) for pattern in EXCLUDED_PATTERNS)


def is_safe_relative(rel_posix: str) -> bool:
    if not rel_posix or rel_posix.startswith("/") or "\\" in rel_posix:
        return False
    parts = PurePosixPath(rel_posix).parts
    return bool(parts) and all(part not in ("", ".", "..") for part in parts)


def validate_manifest(package_dir: Path) -> dict:
    manifest_path = package_dir / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ValueError("manifest.json missing or not a regular file")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schemaVersion") != 1:
        raise ValueError(f"unsupported manifest schemaVersion: {manifest.get('schemaVersion')}")
    for field in ("id", "name", "version", "kinds", "entryPoints"):
        if not manifest.get(field):
            raise ValueError(f"manifest.json missing required field: {field}")
    entry_points = manifest["entryPoints"]
    if not isinstance(entry_points, dict):
        raise ValueError("manifest.json entryPoints must be an object")
    for kind, target in entry_points.items():
        if not isinstance(target, str) or not is_safe_relative(target):
            raise ValueError(f"unsafe entryPoint for {kind}: {target!r}")
        resolved = package_dir / target
        if not resolved.is_file() or resolved.is_symlink():
            raise ValueError(f"entryPoint target missing or not a regular file: {target}")
    return manifest


def extract_git_archive(repo_root: Path, git_ref: str, dest: Path) -> None:
    raw = subprocess.check_output(["git", "archive", f"{git_ref}:omarchy-plugin"], cwd=repo_root)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as archive:
        for member in archive.getmembers():
            if not member.name or member.name in (".", "./"):
                continue
            rel = member.name.removeprefix("./").rstrip("/")
            if not is_safe_relative(rel):
                raise ValueError(f"unsafe archive path: {member.name!r}")
            if member.issym() or member.islnk():
                raise ValueError(f"symlink/hardlink forbidden in git archive: {rel}")
            target = dest / rel
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise ValueError(f"failed to extract archive member: {rel}")
                target.write_bytes(extracted.read())
            else:
                raise ValueError(f"unsupported archive member type: {rel}")


def collect_source_files(source_dir: Path, strict_source: bool) -> list[tuple[str, Path]]:
    items: list[tuple[str, Path]] = []
    for root, dirs, files in os.walk(source_dir, followlinks=False):
        root_path = Path(root)
        rel_dir = root_path.relative_to(source_dir)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            child = root_path / d
            rel_posix = (rel_dir / d).as_posix()
            if child.is_symlink():
                if not is_excluded_relpath(rel_posix):
                    raise ValueError(f"symlink forbidden in source: {rel_posix}")
                continue
            if d in EXCLUDED_DIR_NAMES:
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs
        for name in sorted(files):
            child = root_path / name
            rel_posix = (rel_dir / name).as_posix()
            if rel_posix in GENERATED_FILES:
                continue
            if is_private_relpath(rel_posix):
                if strict_source:
                    raise ValueError(f"private/runtime file forbidden in source: {rel_posix}")
                continue
            if is_excluded_relpath(rel_posix):
                continue
            if child.is_symlink():
                raise ValueError(f"symlink forbidden in source: {rel_posix}")
            mode = child.lstat().st_mode
            if not stat.S_ISREG(mode):
                raise ValueError(f"non-regular file forbidden in source: {rel_posix}")
            items.append((rel_posix, child))
    items.sort(key=lambda pair: pair[0])
    return items


def cmd_stage(args: argparse.Namespace) -> int:
    output = Path(args.output).resolve()
    if output.exists() and any(output.iterdir()):
        raise ValueError(f"output directory must be empty or absent: {output}")
    output.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="roxiproxy-plugin-stage-") as temp_dir:
        if args.git_ref:
            repo_root = Path(args.repo_root).resolve()
            source_dir = Path(temp_dir) / "src"
            source_dir.mkdir()
            extract_git_archive(repo_root, args.git_ref, source_dir)
        else:
            source_dir = Path(args.source_dir).resolve()
            if not source_dir.is_dir():
                raise ValueError(f"source directory does not exist: {source_dir}")

        files = collect_source_files(source_dir, strict_source=args.strict_source)
        staged_paths: dict[str, Path] = {}
        for rel_posix, src_path in files:
            dest = output / rel_posix
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_path, dest)
            dest.chmod(0o755 if rel_posix in EXECUTABLE_RELPATHS else 0o644)
            staged_paths[rel_posix] = dest

        if args.bootstrap_bin:
            bin_src = Path(args.bootstrap_bin)
            if not bin_src.is_file() or bin_src.is_symlink():
                raise ValueError(f"bootstrap binary must be a regular file: {bin_src}")
            rel_posix = "bin/roxiproxy-bootstrap"
            dest = output / rel_posix
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(bin_src, dest)
            dest.chmod(0o755)
            staged_paths[rel_posix] = dest

    manifest = validate_manifest(output)
    checksum_lines = [
        f"{sha256_file(staged_paths[rel])}  {rel}\n"
        for rel in sorted(staged_paths)
    ]
    sums_bytes = "".join(checksum_lines).encode("utf-8")
    (output / "SHA256SUMS").write_bytes(sums_bytes)
    (output / "SHA256SUMS").chmod(0o644)

    metadata = {
        "schema_version": 1,
        "plugin_id": manifest["id"],
        "plugin_version": manifest["version"],
        "file_count": len(staged_paths),
        "includes_bootstrap_binary": "bin/roxiproxy-bootstrap" in staged_paths,
        "tree_sha256": sha256_bytes(sums_bytes),
        "excluded_patterns": list(EXCLUDED_DIR_NAMES) + list(EXCLUDED_EXACT_NAMES) + list(EXCLUDED_PATTERNS),
    }
    meta_text = json.dumps(metadata, indent=2, sort_keys=True) + "\n"
    (output / "release-metadata.json").write_text(meta_text, encoding="utf-8")
    (output / "release-metadata.json").chmod(0o644)

    print(
        json.dumps(
            {
                "ok": True,
                "output": str(output),
                "file_count": metadata["file_count"],
                "tree_sha256": metadata["tree_sha256"],
            },
            sort_keys=True,
        )
    )
    return 0


def parse_checksums(sums_path: Path) -> dict[str, str]:
    if not sums_path.is_file() or sums_path.is_symlink():
        raise ValueError("SHA256SUMS missing or not a regular file")
    entries: dict[str, str] = {}
    for lineno, raw in enumerate(sums_path.read_text(encoding="utf-8").splitlines(), start=1):
        if "  " not in raw:
            raise ValueError(f"malformed SHA256SUMS line {lineno}")
        digest, rel = raw.split("  ", 1)
        if len(digest) != 64 or not all(ch in "0123456789abcdef" for ch in digest):
            raise ValueError(f"invalid sha256 hex on line {lineno}")
        if not is_safe_relative(rel) or rel in GENERATED_FILES:
            raise ValueError(f"unsafe or reserved path in SHA256SUMS: {rel!r}")
        if rel in entries:
            raise ValueError(f"duplicate path in SHA256SUMS: {rel}")
        entries[rel] = digest
    return entries


def cmd_verify(args: argparse.Namespace) -> int:
    package_dir = Path(args.package_dir).resolve()
    if not package_dir.is_dir():
        raise ValueError(f"package directory does not exist: {package_dir}")

    allow_git = bool(args.allow_git_dir)
    actual_files: set[str] = set()
    for root, dirs, files in os.walk(package_dir, followlinks=False):
        root_path = Path(root)
        rel_dir = root_path.relative_to(package_dir)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            child = root_path / d
            rel_posix = (rel_dir / d).as_posix()
            if d == ".git" and allow_git:
                continue
            if child.is_symlink():
                raise ValueError(f"symlink forbidden in package: {rel_posix}")
            if d in EXCLUDED_DIR_NAMES:
                raise ValueError(f"forbidden directory in package: {rel_posix}")
            kept_dirs.append(d)
        dirs[:] = kept_dirs
        for name in sorted(files):
            child = root_path / name
            rel_posix = (rel_dir / name).as_posix()
            if child.is_symlink():
                raise ValueError(f"symlink forbidden in package: {rel_posix}")
            mode = child.lstat().st_mode
            if not stat.S_ISREG(mode):
                raise ValueError(f"non-regular file forbidden in package: {rel_posix}")
            if is_excluded_relpath(rel_posix, allow_git_dir=allow_git):
                raise ValueError(f"forbidden/private file in package: {rel_posix}")
            if rel_posix not in GENERATED_FILES:
                actual_files.add(rel_posix)

    manifest = validate_manifest(package_dir)
    sums_path = package_dir / "SHA256SUMS"
    expected_sums = parse_checksums(sums_path)

    missing = sorted(set(expected_sums) - actual_files)
    extra = sorted(actual_files - set(expected_sums))
    if missing:
        raise ValueError(f"files listed in SHA256SUMS missing on disk: {missing}")
    if extra:
        raise ValueError(f"unlisted extra files present on disk: {extra}")

    for rel, expected_digest in sorted(expected_sums.items()):
        actual_digest = sha256_file(package_dir / rel)
        if actual_digest != expected_digest:
            raise ValueError(f"checksum mismatch for {rel}: expected {expected_digest}, got {actual_digest}")

    meta_path = package_dir / "release-metadata.json"
    if not meta_path.is_file() or meta_path.is_symlink():
        raise ValueError("release-metadata.json missing or not a regular file")
    metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    tree_sha256 = sha256_bytes(sums_path.read_bytes())
    if metadata.get("schema_version") != 1:
        raise ValueError("unsupported release-metadata schema_version")
    if metadata.get("plugin_id") != manifest["id"]:
        raise ValueError("release-metadata plugin_id mismatch")
    if metadata.get("plugin_version") != manifest["version"]:
        raise ValueError("release-metadata plugin_version mismatch")
    if metadata.get("file_count") != len(expected_sums):
        raise ValueError("release-metadata file_count mismatch")
    if metadata.get("includes_bootstrap_binary") != ("bin/roxiproxy-bootstrap" in expected_sums):
        raise ValueError("release-metadata includes_bootstrap_binary mismatch")
    if metadata.get("tree_sha256") != tree_sha256:
        raise ValueError("release-metadata tree_sha256 mismatch")

    validator = shutil.which("omarchy-plugin-validate")
    if validator:
        proc = subprocess.run([validator, str(package_dir)], capture_output=True, text=True, timeout=15)
        if proc.returncode != 0:
            raise ValueError(f"omarchy-plugin-validate failed: {proc.stdout}{proc.stderr}")
    elif args.require_omarchy_validate:
        raise ValueError("omarchy-plugin-validate not found on PATH")

    print(
        json.dumps(
            {
                "ok": True,
                "package_dir": str(package_dir),
                "plugin_id": manifest["id"],
                "file_count": len(expected_sums),
                "tree_sha256": tree_sha256,
                "omarchy_validated": bool(validator),
            },
            sort_keys=True,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Stage and verify reproducible Omarchy plugin releases")
    sub = parser.add_subparsers(dest="command", required=True)

    stage = sub.add_parser("stage", help="Create a clean reproducible plugin release root")
    src_group = stage.add_mutually_exclusive_group()
    src_group.add_argument("--source-dir", default="omarchy-plugin")
    src_group.add_argument("--git-ref", help="Extract omarchy-plugin from a Git ref via git archive")
    stage.add_argument("--repo-root", default=".")
    stage.add_argument("--bootstrap-bin", help="Optional path to roxiproxy-bootstrap binary")
    stage.add_argument("--strict-source", action="store_true", help="Fail if private/runtime files exist in source")
    stage.add_argument("--output", required=True)
    stage.set_defaults(func=cmd_stage)

    verify = sub.add_parser("verify", help="Verify manifest, checksums, cleanliness, and optional Omarchy validation")
    verify.add_argument("--package-dir", required=True)
    verify.add_argument("--require-omarchy-validate", action="store_true")
    verify.add_argument("--allow-git-dir", action="store_true", help="Ignore top-level .git when verifying a cloned checkout")
    verify.set_defaults(func=cmd_verify)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return args.func(args)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
