#!/usr/bin/env python3
"""Generate a deterministic offline CycloneDX 1.5 SBOM and audit Cargo.lock licenses."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ALLOWED_LICENSES = frozenset(
    (
        "MIT",
        "Apache-2.0",
        "Apache-2.0 WITH LLVM-exception",
        "ISC",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "Unicode-3.0",
        "Unicode-DFS-2016",
        "CDLA-Permissive-2.0",
        "Unlicense",
        "Zlib",
        "CC0-1.0",
        "BSL-1.0",
        "MPL-2.0",
    )
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
TOKEN_RE = re.compile(r"\(|\)|/|[^\s()/]+")


def tokenize_spdx(expr: str) -> list[str]:
    raw = TOKEN_RE.findall(expr.strip())
    tokens: list[str] = []
    i = 0
    while i < len(raw):
        tok = raw[i]
        if i + 2 < len(raw) and raw[i + 1].upper() == "WITH":
            tokens.append(f"{tok} WITH {raw[i + 2]}")
            i += 3
        else:
            tokens.append(tok)
            i += 1
    return tokens


def evaluate_spdx(expr: str, allowlist: frozenset[str] = ALLOWED_LICENSES) -> bool:
    tokens = tokenize_spdx(expr)
    if not tokens:
        return False
    pos = 0

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and (tokens[pos].upper() == "OR" or tokens[pos] == "/"):
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_primary()
        while pos < len(tokens) and tokens[pos].upper() == "AND":
            pos += 1
            rhs = parse_primary()
            val = val and rhs
        return val

    def parse_primary() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError(f"unexpected end of SPDX expression: {expr!r}")
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError(f"unclosed parenthesis in SPDX expression: {expr!r}")
            pos += 1
            return val
        if tok in (")", "/") or tok.upper() in ("AND", "OR"):
            raise ValueError(f"unexpected token {tok!r} in SPDX expression: {expr!r}")
        pos += 1
        return tok in allowlist

    result = parse_or()
    if pos != len(tokens):
        raise ValueError(f"trailing tokens in SPDX expression: {expr!r}")
    return result


def load_cargo_lock(lock_path: Path) -> list[dict]:
    data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    packages = data.get("package", [])
    if not isinstance(packages, list) or not packages:
        raise ValueError(f"no packages found in {lock_path}")
    return packages


def load_cargo_metadata(manifest_dir: Path, metadata_json: Path | None) -> dict:
    if metadata_json is not None:
        return json.loads(metadata_json.read_text(encoding="utf-8"))
    out = subprocess.check_output(
        ["cargo", "metadata", "--offline", "--locked", "--format-version", "1"],
        cwd=manifest_dir,
        text=True,
    )
    return json.loads(out)


def build_sbom_and_audit(
    manifest_dir: Path,
    metadata_json: Path | None = None,
    lock_only: bool = False,
) -> tuple[dict, list[str], dict]:
    lock_path = manifest_dir / "Cargo.lock"
    if not lock_path.is_file() or lock_path.is_symlink():
        raise ValueError(f"Cargo.lock missing or unsafe: {lock_path}")
    lock_sha256 = hashlib.sha256(lock_path.read_bytes()).hexdigest()
    locked_pkgs = load_cargo_lock(lock_path)

    meta_by_key: dict[tuple[str, str], dict] = {}
    if not lock_only:
        metadata = load_cargo_metadata(manifest_dir, metadata_json)
        for pkg in metadata.get("packages", []):
            key = (pkg["name"], pkg["version"])
            meta_by_key[key] = pkg

    errors: list[str] = []
    components: list[dict] = []
    license_counts: dict[str, int] = {}
    third_party_count = 0
    workspace_count = 0

    for pkg in sorted(locked_pkgs, key=lambda p: (p["name"], p["version"], p.get("source", ""))):
        name = pkg["name"]
        version = pkg["version"]
        source = pkg.get("source")
        checksum = pkg.get("checksum")
        meta = meta_by_key.get((name, version), {})
        license_expr = (meta.get("license") or "").strip()
        is_third_party = source is not None

        if is_third_party:
            third_party_count += 1
            if source.startswith("git+"):
                errors.append(f"unpinned git dependency source forbidden: {name} {version} ({source})")
            if not checksum or not HEX64_RE.match(str(checksum)):
                errors.append(f"missing or invalid sha256 checksum: {name} {version}")
            if not lock_only:
                if not license_expr:
                    errors.append(f"missing SPDX license metadata: {name} {version}")
                else:
                    try:
                        if not evaluate_spdx(license_expr):
                            errors.append(
                                f"license expression rejected by permissive allowlist: {name} {version} ({license_expr})"
                            )
                    except ValueError as exc:
                        errors.append(str(exc))
                license_counts[license_expr or "MISSING"] = license_counts.get(license_expr or "MISSING", 0) + 1
        else:
            workspace_count += 1

        bom_ref = f"pkg:cargo/{name}@{version}"
        comp: dict = {
            "bom-ref": bom_ref,
            "name": name,
            "purl": bom_ref,
            "scope": "required",
            "type": "application" if not is_third_party else "library",
            "version": version,
        }
        if is_third_party and checksum and HEX64_RE.match(str(checksum)):
            comp["hashes"] = [{"alg": "SHA-256", "content": str(checksum)}]
        if license_expr:
            comp["licenses"] = [{"expression": license_expr}]
        if source:
            comp["properties"] = [{"name": "cargo:source", "value": source}]
        components.append(comp)

    sbom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "components": components,
        "metadata": {
            "component": {
                "name": "roxiproxy-workspace",
                "type": "application",
            },
            "properties": [
                {"name": "roxiproxy:cargo_lock_sha256", "value": lock_sha256},
                {"name": "roxiproxy:third_party_count", "value": str(third_party_count)},
                {"name": "roxiproxy:workspace_count", "value": str(workspace_count)},
            ],
        },
        "specVersion": "1.5",
        "version": 1,
    }
    summary = {
        "cargo_lock_sha256": lock_sha256,
        "total_components": len(components),
        "third_party_count": third_party_count,
        "workspace_count": workspace_count,
        "license_counts": dict(sorted(license_counts.items())),
        "error_count": len(errors),
    }
    return sbom, errors, summary


def render_markdown(summary: dict) -> str:
    lines = [
        "# RoxiProxy Cargo Dependency & License Inventory",
        "",
        f"- `Cargo.lock` SHA-256: `{summary['cargo_lock_sha256']}`",
        f"- Total locked components: `{summary['total_components']}`",
        f"- Workspace crates: `{summary['workspace_count']}`",
        f"- Third-party crates: `{summary['third_party_count']}`",
        "",
        "## License Expressions (Third-Party)",
        "",
        "| License Expression | Count |",
        "|---|---|",
    ]
    for expr, count in sorted(summary["license_counts"].items()):
        lines.append(f"| `{expr}` | {count} |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline CycloneDX SBOM generator and license auditor")
    parser.add_argument("--manifest-dir", default="core", help="Workspace directory containing Cargo.lock")
    parser.add_argument("--metadata-json", help="Optional pre-captured cargo metadata JSON file")
    parser.add_argument("--lock-only", action="store_true", help="Check Cargo.lock checksums/sources without cargo metadata")
    parser.add_argument("--sbom-out", help="Write deterministic CycloneDX JSON SBOM to path")
    parser.add_argument("--markdown-out", help="Write deterministic Markdown license summary to path")
    parser.add_argument("--verify", action="store_true", help="Fail non-zero if any audit violation is detected")
    args = parser.parse_args()

    try:
        sbom, errors, summary = build_sbom_and_audit(
            Path(args.manifest_dir).resolve(),
            Path(args.metadata_json).resolve() if args.metadata_json else None,
            lock_only=args.lock_only,
        )
        if args.sbom_out:
            out_path = Path(args.sbom_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.markdown_out:
            md_path = Path(args.markdown_out)
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text(render_markdown(summary), encoding="utf-8")
        if args.verify and errors:
            print(json.dumps({"ok": False, "errors": errors, "summary": summary}, sort_keys=True), file=sys.stderr)
            return 1
        print(json.dumps({"ok": len(errors) == 0, "summary": summary, "errors": errors}, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
