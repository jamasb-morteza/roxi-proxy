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

## RP-04D.02C.04A — explicit identity-preserving metadata reimport

The local CLI now also accepts a strict version 1 reimport JSON object
with an updates array, each entry carrying id, expected_revision and spec.
The existing 65536-byte and 128-row limits apply. Duplicate target IDs,
unknown fields, missing profiles, invalid specs and stale revisions are
rejected. No heuristic matching or automatic merge is performed. Preview
is read-only and requires an existing store.

    roxiproxy profile preview-reimport --json < metadata-updates.json
    roxiproxy profile apply-reimport --review-token REVIEW_TOKEN --consent --json < metadata-updates.json

Preview identifies each exact row, revision, whether metadata differs,
whether bound endpoint fields change, and credential presence only.
Apply rechecks the input/snapshot checksum, consent, exact identities
and revisions inside an immediate transaction. It updates only spec and
revision columns for changed rows; no-op rows retain their revision.
Existing credential-bearing profiles cannot change bound endpoint
fields. Membership references and stable IDs are preserved. No credential
entry, export, replacement, deletion or runtime authorization. Any
invalid row or write error aborts the whole operation.
This is explicit local structural metadata reconciliation, not automatic
legacy or subscription synchronization. The checksum conservatively
rejects unrelated profile changes. Continuous daemon mutation
coordination and UI reimport remain open.

Three new tests passed: actual local CLI reimport with group membership
preservation, unchanged row and stale replay rejection; SQLite
trigger-induced second update failure restores all original rows;
duplicate/missing/stale ID rejection and no-op revision preservation.
230 regular Rust tests passed, zero failed, 11 default-ignored. Strict
Clippy, formatting and diff checks passed. No live plugin, real user
database, credential input or network changes.

## RP-04D.02C.04B — source reimport UI

The source Core panel now offers a separate collapsed metadata update
section alongside append-only import. The existing process bridge
and view are shared, with explicit import/reimport modes and a dedicated
reimport DTO. Reimport requires exact stable IDs and safe positive
revisions, preserves the exact reviewed input, rejects duplicate IDs
and checks every preview/receipt identity and revision. Endpoint
changes are distinguished from other metadata changes. Unchanged rows
are not mutated. Review is consumed on apply, no automatic retry,
credential entry, external source fetch or live connection activation.
Actual isolated CLI/SQLite + Quickshell acceptance verified a changed
and unchanged row, group membership preserved, wrong receipt identity,
consent/duplicate/revision/input/overlap gates, re-preview and review
withdrawal. Nine earlier QML scenarios also passed. 230 regular Rust
tests passed, 11 default-ignored, strict Clippy and format passed.
No live rollout or physical desktop-click acceptance.
