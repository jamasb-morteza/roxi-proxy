# Plugin Release Packaging & Verification (`RP-08.01`)

Status: **Implemented and verified in isolated tests** (offline reproducible local staging; remote publication, CI signing, and SBOM/license audit remain open).

## Tool

`scripts/package_plugin_release.py` (pure Python standard library, executable):

- `stage`: builds a clean installable Omarchy plugin repository root (`manifest.json` at root, normalized permissions `0o755`/`0o644`, optional `bin/roxiproxy-bootstrap`), excluding dev/test artifacts (`tests/`, `__pycache__/`, `*.pyc`, `*.pyo`, `.git/`) and private/runtime files (`.DS_Store`, `state.json`, `probes.json`, `*.backup*`, `*.bak`, `*.orig`, `*.sqlite*`, `*.db`, `*.key`, `*.pem`, `credentials*`, `*.log`). Supports `--source-dir` or `--git-ref` (`git archive`) and `--strict-source` (refuses private/runtime files in source). Writes deterministic sorted `SHA256SUMS` and timestamp-free `release-metadata.json` (`tree_sha256`).
- `verify`: rejects symlinks, non-regular files, forbidden/private files, missing or unlisted extra files, checksum mismatches, and `release-metadata.json` mismatches; validates `manifest.json` schema and entry points; runs `omarchy-plugin-validate` (required with `--require-omarchy-validate`). Supports `--allow-git-dir` for checking a cloned checkout.

## Guarantees & Verification

`omarchy-plugin/tests/native/test_plugin_release_packaging.py` verifies:

1. Two independent `stage` builds produce byte-identical `SHA256SUMS` and `release-metadata.json`.
2. Zero `tests/`, `__pycache__/`, `*.pyc`, symlinks, or private files appear in the staged root, and `omarchy-plugin-validate` passes.
3. Negative rejection of a tampered QML file, unlisted `state.json` / `secret.key`, symlinks, and `--strict-source` private files.
4. Full isolated `bwrap` lifecycle with a disposable bare Git repo: `omarchy-plugin-add --enable`, installed checkout `verify --allow-git-dir --require-omarchy-validate`, `omarchy-plugin-remove`, and preservation of `~/.local/share/roxiproxy/shared-core-sentinel.txt`.

## Remaining Release Gates (`RP-08`)

- Signed remote release artifact hosting and CI automation.
- SBOM and license audit.
- Fresh-machine Wayland host acceptance without Python/Cargo/npm.
