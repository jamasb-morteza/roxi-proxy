# RP-04D.01 — local profile metadata administration

Rust local CLI actions for create/show/update/delete of structural profile
metadata through the existing private SQLite repository. No connection
activation or credential input. The existing IPC v4 paginated inventory
remains unchanged. The new actions return metadata, has_credential and
runtime_ready=false; endpoint metadata is visible to the local CLI user.

- Create and update consume at most 4096 bytes of strict ProfileSpec JSON
  from stdin (unknown fields rejected, no raw parsing errors returned).
- Create/update/delete require explicit --consent; update/delete require
  an exact positive revision. Create validates before initializing storage.
- Show/update/delete look up an existing store/row without initializing
  a missing repository during ordinary use.
- Update retains the vault credential only with unchanged bound endpoint
  fields; repository-level revision check remains transactional. Credentials
  cannot be submitted via this interface.
- Deletion is a repository operation, not a confirmed disconnect or secure
  erasure. No cross-process transaction tying administrative mutation to
  the daemon is yet implemented. Existing captured diagnostic observations
  remain historical until reconciliation. No public activation permission.

Commands:
    roxiproxy profile create --consent --json < metadata.json
    roxiproxy profile show PROFILE_ID --json
    roxiproxy profile update PROFILE_ID --revision REVISION --consent --json < metadata.json
    roxiproxy profile delete PROFILE_ID --revision REVISION --consent --json

These commands target the new Rust store, not legacy Python data.

Evidence: three real CLI process tests with disposable HOME and SQLite
storage, including consent, missing-store refusal, revision conflicts,
invalid/oversize input, no echo of unexpected credential fields, preserved
credential binding and actual ciphertext decryption through the repository.
216 regular tests passed, zero failed, 11 ignored. Strict Clippy, format,
diff check passed. No live plugin, network or user profile modification.

Remaining RP-04D: credential mutation/import UI, groups, dependency-aware
imports/reimports, migrations and daemon-coordinated mutation fencing.

Subsequent RP-04C.04B.02B.03A checks the current saved revision at public diagnostic Probe admission and revokes an exact outdated session; this is not cross-process transactional fencing. See PROFILE_REVISION_RECONCILIATION.md.
