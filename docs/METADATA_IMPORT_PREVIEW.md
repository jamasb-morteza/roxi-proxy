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

## RP-04D.02C.03B — reviewed transactional append

An existing initialized profile store now returns a deterministic
review_token in the preview. It binds the exact input bytes and an
ordered snapshot of all stored profile IDs, revisions, specs and
credential-presence flags. This token is a staleness checksum, not a
secret, signature or authorization grant. An uninitialized store returns
null; Apply will not create or repair storage. Explicit initialization
with the existing group init command is required before reviewing an
empty new store.

    roxiproxy profile preview-import --json < metadata-batch.json
    roxiproxy profile apply-import --review-token REVIEW_TOKEN --consent --json < metadata-batch.json

Apply requires explicit consent, all structurally valid rows, the
same exact input and a matching current profile metadata snapshot.
An immediate SQLite transaction rechecks the checksum and computes
the selection from the locked snapshot. Only NewMetadata rows are
appended; similar and repeated rows are skipped, with explicit counts.
Each inserted row receives a random ID and revision 1. No credential,
existing profile or membership is written or replaced. No-op reimport
after a new review returns an empty receipt; replay of the prior
successful nonempty import is rejected as stale. Any insert failure
rolls back the batch. The review does not bind unrelated group changes
or establish continuous daemon synchronization. It is not full provider
identity deduplication, nor an update/reconciliation mechanism.

Four additional tests passed: actual CLI consent and exact-byte review
checks, preserved old metadata, no-op reimport and missing-store refusal;
stale profile revision and invalid batch rejection; concurrent same-token
apply (exactly one successful commit); SQLite trigger-induced second
insert failure rolls back the first. 227 regular Rust tests passed,
zero failed, 11 default-ignored. Strict Clippy, format, diff check passed.
No live database, plugin deployment, credential entry or network
activation. Credential entry remains previously blocked and was not
retried. GUI import and dependency-aware legacy reimport remain open.

## RP-04D.02C.03C — source metadata import UI

CoreStatus source exposes a collapsible metadata-only JSON input,
explicit preview, row classification, confirmation and apply receipt.
No automatic store initialization. The input is bounded and limited to
structural ProfileSpec fields, with the exact reviewed text passed via
the local CLI stdin. No raw proxy links or authentication input.
Separate action/DTO/handler/view; strict response checks reject malformed
row classifications and receipts, and the apply action consumes the
review. Editing input invalidates the review. Unconfirmed mutations are
not automatically retried; refresh saved profiles and preview again.
An actual Quickshell bridge test with real CLI/disposable SQLite passed
preview, append, re-preview, consent/input/overlap gates, invalid receipt
rejection and unchanged existing profile. Initial QML validation failed;
preserving raw input instead of rebuilding JS objects fixed the test.
Eight existing group/profile QML scenarios passed. Full Rust regression,
strict Clippy, formatting and manifest validation passed. No live plugin
deployment, physical desktop-click acceptance, actual user data or
network changes. Legacy reimport, credential entry and full subscription
lifecycle remain open.
