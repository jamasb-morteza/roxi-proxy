# RP-04D.02B — local group metadata and transactional membership

Local Rust administration of named groups and their profile membership.
This is organizational metadata only. It does not choose, activate or
route traffic through any provider.

## Storage

Explicit consented group init migrates the existing profile SQLite
schema v1 to v2 in a single transaction. Fresh ordinary profile
initialization remains v1. Current readers/writers support both versions;
group operations require v2. Read-only open does not migrate or create.
Migration is idempotent and fails on conflicting tables without
overwriting them. The v2 schema is not backward readable by older v1-only
binaries. No automatic downgrade/backup or installed-user migration;
before deploying v2, review backup/restore and compatible Core rollout.

Group identities are random 128-bit IDs, distinct from ProfileId types,
and revisions are positive monotonic integers. Labels are nonempty,
bounded to 160 UTF-8 bytes and control-free; duplicate labels are allowed
and IDs distinguish them. Up to 1024 groups and 128 members per group.
Membership is many-to-many, deduplicated and returned in profile-ID order.
No selected group, default route, priority or ordering policy is added.

Writes use immediate SQLite transactions with revision fencing. Full
membership replacement validates the entire requested set before changes,
rejects duplicate/missing profiles, and advances the group revision.
Group deletion cascades membership rows only, preserving profiles.
Profile deletion is blocked while any membership refers to it; the
existing CLI returns INVALID_PROFILE with a fixed membership field reason.
Foreign-key definitions are checked on v2 open. Profile and group rows
are read from consistent SQLite transactions for group inventory.
Pagination is by group ID, at most 50 groups per CLI page; no cross-page
snapshot is promised.

## Local CLI

    roxiproxy group init --consent --json
    roxiproxy group create --label Work --consent --json
    roxiproxy group list --limit 25 --json
    roxiproxy group show GROUP_ID --json
    roxiproxy group rename GROUP_ID --revision 1 --label Personal --consent --json
    roxiproxy group replace-members GROUP_ID --revision 2 --member PROFILE_ID --consent --json
    roxiproxy group delete GROUP_ID --revision 3 --consent --json

Replace-members takes the entire desired membership, not an append
operation. Repeated --member flags represent multiple distinct members;
no member flags explicitly clears the membership. Local CLI only;
IPC, QML, sorting/reordering UI, import/reimport and group policy remain
open. No credential entry or export was added. The separate attempted
credential input task was stopped by tool safety controls and not retried.

## Evidence

Four new tests: three real SQLite storage tests (explicit and idempotent
migration with read-only checks, atomic membership and preserved profiles,
failed migration rollback) and one real local CLI lifecycle with disposable
HOME, pagination and stale revisions. Full locked offline Rust workspace:
221 passed, 0 failed, 11 default-ignored. Strict Clippy, format and git
diff check passed. No live plugin, real user store or network modified.

## RP-04D.02C.01 — read-only QML inventory

CoreStatus source now exposes Saved Core groups with explicit refresh,
label, member count, revision and cursor pagination. A dedicated action
uses fixed local CLI argv; DTO decoding enforces a 65536-character response,
10 groups/page, 128 members/group, ordered unique IDs, bounded labels,
safe integer revisions and cursor consistency. The handler rejects
overlap and clears observations when Core access is withdrawn. No automatic
migration, group mutation, connection activation or IPC extension.

Four real Quickshell scenarios passed: missing store (no creation),
v1 store (no migration), actual local CLI with 11 groups across two
pages (database bytes unchanged), and rejected duplicate member IDs
in a controlled malformed response. Three prior profile inventory
scenarios also passed. Locked offline workspace build, handler qmllint,
plugin manifest validation and git diff check passed. The previous
221-test Rust regression is unchanged (no Rust code changes here).
The actual populated test uses real CLI and disposable SQLite store,
not a simulated successful inventory. The source panel is not deployed
over the active legacy widget. No live database migration performed.

## RP-04D.02C.02 — consented group mutation UI

CoreStatus source now supports create, rename, full membership editing and
delete using the existing local Rust CLI. Fixed argv construction, strict
UTF-8 label limits, exact identity/revision response checks, confirmation
and fresh independent list reads after mutation. Existing members outside
the loaded profile page are preserved and can be individually removed.
No automatic schema migration; group editing requires explicitly prepared
v2 storage. A failed or interrupted mutation is reported unconfirmed,
not rolled back or retried by the panel. Local CLI remains the transport;
no new IPC methods or routing policy.

Actual Quickshell bridge test with real CLI/disposable SQLite passed
create/rename/membership/delete, consent and stale revision rejection,
duplicate membership refusal, malformed acknowledgment refusal and
preserved profile after group deletion. Four prior group inventory and
three profile inventory scenarios passed. The test drives the bridge,
not physical desktop clicks. Full Rust regression: 221 passed, zero
failed, 11 ignored. Strict Clippy, format, qmllint, manifest validation
and diff checks passed. No live plugin, real data or network changed.

Subsequent RP-04E.01 supports group storage in schema v3. Group init
reports the actual schema version (2 or 3) and never downgrades v3.
See SUBSCRIPTION_REGISTRY.md for the explicit subscription upgrade.
