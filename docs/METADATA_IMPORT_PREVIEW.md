# RP-04D.02C.03A — metadata-only import preview

Read-only local CLI preview of a strict JSON metadata batch. Input is a
schema_version=1 object with a profiles array of existing ProfileSpec
structural records; unknown fields, unsupported versions, empty batches,
more than 128 rows or more than 65536 input bytes are rejected. No raw
connection URL, subscription fetch, credential input or import mutation.

The preview takes a bounded SQLite metadata snapshot (one statement,
at most 10000 rows), without credential decryption or database creation.
Missing profile directory can be previewed as uninitialized; an existing
but incomplete/unsafe/unreadable database is refused. Structural validation
uses the existing ProfileSpec validator. The result exposes zero-based
input indices, state, number of matching stored metadata entries, the
index of an earlier similar input where present, and stable error codes.
No raw input fields, stored profile identities or secrets are echoed.

Similarity compares engine/protocol, normalized IP or DNS hostname,
port, transport and security. Labels are intentionally ignored. DNS
comparison ignores case and a trailing dot, but does not resolve names.
This is structural similarity, not confirmed duplicate provider identity:
authentication and engine-specific parameters are absent. An invalid
record with correctly shaped metadata gets the Invalid state; malformed
JSON, missing fields or invalid enum encodings reject the entire batch.
No automatic merging, update or deletion.

    roxiproxy profile preview-import --json < metadata-batch.json

Output flags writes_performed=false and runtime_ready=false are invariant.
Preview is point-in-time only, not a transaction token for a future import.
Remaining: transactionally revalidated metadata application, legacy
import adapters, credential input (previously blocked, not retried),
reimport and actual UI integration.

Two new actual CLI/SQLite tests passed (fresh preview without creating
storage, normalized similarity/repeated input, invalid row, existing
database bytes unchanged, malformed and oversized batch rejection,
incomplete store rejection). Full locked offline Rust workspace:
223 passed, zero failed, 11 default-ignored. Strict Clippy, formatting
and git diff check passed. No live plugin, real user store or network
changes performed.
