"""Offline tests for deterministic CycloneDX SBOM generation and SPDX license auditing."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts/generate_sbom_audit.py"
CORE = REPO / "core"


def run_script(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=30)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="roxiproxy-sbom-audit-") as directory:
        root = Path(directory)
        sbom_a = root / "sbom-a.json"
        sbom_b = root / "sbom-b.json"
        md_a = root / "licenses-a.md"
        md_b = root / "licenses-b.md"

        r1 = run_script("--manifest-dir", str(CORE), "--sbom-out", str(sbom_a), "--markdown-out", str(md_a), "--verify")
        assert r1.returncode == 0, r1.stdout + r1.stderr
        r2 = run_script("--manifest-dir", str(CORE), "--sbom-out", str(sbom_b), "--markdown-out", str(md_b), "--verify")
        assert r2.returncode == 0, r2.stdout + r2.stderr

        assert sbom_a.read_bytes() == sbom_b.read_bytes(), "SBOM JSON not byte-identical across runs"
        assert md_a.read_bytes() == md_b.read_bytes(), "Markdown inventory not byte-identical across runs"
        payload = json.loads(r1.stdout)
        assert payload["ok"] is True
        sbom = json.loads(sbom_a.read_text(encoding="utf-8"))
        assert sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.5"
        assert payload["summary"]["total_components"] == len(sbom["components"])
        assert payload["summary"]["third_party_count"] > 100
        print(
            f"Real workspace SBOM reproducibility & license audit: PASS ({payload['summary']['total_components']} components)",
            flush=True,
        )

        # Negative test 1: missing checksum rejected.
        bad_checksum = root / "bad_checksum"
        bad_checksum.mkdir()
        (bad_checksum / "Cargo.lock").write_text(
            'version = 4\n\n[[package]]\nname = "evil"\nversion = "0.1.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
            encoding="utf-8",
        )
        res = run_script("--manifest-dir", str(bad_checksum), "--lock-only", "--verify")
        assert res.returncode != 0 and "checksum" in res.stderr

        # Negative test 2: unpinned git+ source rejected.
        bad_git = root / "bad_git"
        bad_git.mkdir()
        (bad_git / "Cargo.lock").write_text(
            'version = 4\n\n[[package]]\nname = "gitdep"\nversion = "0.1.0"\n'
            'source = "git+https://example.invalid/repo.git"\n'
            f'checksum = "{"a" * 64}"\n',
            encoding="utf-8",
        )
        res = run_script("--manifest-dir", str(bad_git), "--lock-only", "--verify")
        assert res.returncode != 0 and "git" in res.stderr

        # Negative test 3: copyleft-only GPL-3.0-only rejected; dual MIT OR LGPL-2.1-or-later accepted.
        bad_lic = root / "bad_lic"
        bad_lic.mkdir()
        (bad_lic / "Cargo.lock").write_text(
            'version = 4\n\n[[package]]\nname = "gplpkg"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum = "{"b" * 64}"\n',
            encoding="utf-8",
        )
        bad_meta = bad_lic / "meta.json"
        bad_meta.write_text(
            json.dumps({"packages": [{"name": "gplpkg", "version": "1.0.0", "license": "GPL-3.0-only"}]}),
            encoding="utf-8",
        )
        res = run_script("--manifest-dir", str(bad_lic), "--metadata-json", str(bad_meta), "--verify")
        assert res.returncode != 0 and "allowlist" in res.stderr

        dual_meta = bad_lic / "dual-meta.json"
        dual_meta.write_text(
            json.dumps({"packages": [{"name": "gplpkg", "version": "1.0.0", "license": "MIT OR LGPL-2.1-or-later"}]}),
            encoding="utf-8",
        )
        res = run_script("--manifest-dir", str(bad_lic), "--metadata-json", str(dual_meta), "--verify")
        assert res.returncode == 0, res.stdout + res.stderr
        print("Negative checksum/git/license & dual-license checks: PASS", flush=True)


if __name__ == "__main__":
    main()
