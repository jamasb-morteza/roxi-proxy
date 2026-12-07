# RP-04C.04A — read-only saved-profile inventory

This is a partial development slice of RP-04C.04, not connection activation.
RP-04C.03 real route acceptance and Xray remain open. No public StartProfile,
persistent native listener, profile/instance association or routing authorization
is introduced.

## IPC
Version 4 is explicitly negotiated only by a controller with a configured
profile repository path. It advertises Ping and ProfileInventory. Existing
versions 1/2/3 (ping, events, instance list/stop respectively) retain their
contracts and do not accept ListProfiles. Version 4 is read-only and does not
replace the instance-control API.

ListProfiles takes limit 1..50 and an optional 32-character lowercase hex
cursor. The server queries one additional row to determine whether there is a
next page. Results are ordered by profile ID; pagination is not a transaction
snapshot across requests. The client checks the response bounds, ordered IDs,
revision, label and cursor. Only profile ID, revision, label, engine, protocol,
transport, security and credential-presence flag are returned. Server hostname,
port and vault bytes are omitted. No credential lookup/decryption, process
launch or network probe occurs. Missing/unsafe/unavailable stores produce
PROFILE_STORE_UNAVAILABLE rather than an invented empty list. An existing empty
store can legitimately return zero profiles. The repository is opened using
the existing read-only action. No store initialization or DB mutation.
The bounded same-UID Unix IPC contract remains in effect. Repository access
runs in a blocking worker, with a one-per-controller semaphore held by the
worker until it actually finishes even if the request times out.

## CLI and Omarchy
    roxiproxy profiles --json
    roxiproxy profiles --limit 25 --after PROFILE_ID --json

The CLI uses exact v4 negotiation, reports an incompatible old daemon or
invalid cursor as a structured error. Existing instance inventory remains
available separately using the v3 instances command.
A new QML ProfileInventoryBridge and ProfileInventory view are integrated in
the Core tab source. Only on explicit refresh/next-page click while Core
reports ready and is not busy, execute the fixed installed CLI entrypoint
HOME/.local/bin/roxiproxy, without a shell or PATH search. This assumes the
user's installed CLI entrypoint is trusted, like other same-UID local commands;
it does not itself verify the CLI signature. Old/missing CLI is an error.
Strict bounded response decoding checks metadata schema and cursor; text is
plain text and no raw response or credential is displayed. Clear the page
on refresh, error or loss of Core permission. Display the status "Route not
verified" for every saved profile, not a connected/disconnected claim. No
automatic polling, no start/stop or edit actions in this view. The page is an
inventory observation, not live routing state. No active plugin deployment.

## Evidence
196 regular Rust tests passed (194 previous + 2), zero failed; 11 opt-in/helper
tests ignored. New real daemon lifecycle test uses an isolated private
repository with three saved profiles and actual Unix IPC v4: missing-store
error with no creation, two pages, credential presence but no secret or
hostname in serialized data, unchanged database bytes, unchanged v2 ping
and v3 instance inventory, rejected v4-only method under v3. CLI subprocess
test checks invalid cursor and legacy protocol refusal. Strict Clippy,
locked offline build, formatting and git diff check passed.
Three QML scenarios passed with actual Quickshell: real CLI + daemon missing
store; controlled test-only CLI fixture for two populated pages and invalidation;
malformed metadata with extra credential field rejected. The ten prior
CoreBridge scenarios also passed. Manifest validation and bridge qmllint
passed. Positive populated QML test uses fixture responses, not a live
database; actual populated IPC acceptance is the Rust lifecycle test.

Reproduce:
    cd core && cargo test --workspace --locked --offline && cd ..
    python3 omarchy-plugin/tests/native/test_profile_inventory.py
    python3 omarchy-plugin/tests/native/test_bridge.py

## Remaining
Public profile-start integration, native persistent sessions, exact-route
readiness, per-instance profile/revision tracking, active connection UI,
and full per-protocol real route acceptance remain open. No retry of the
previous blocked route test, Xray installation, real user profile reads,
system service/routing change, or active plugin deployment.

RP-04C.04B.01 adds profile-bound lifecycle observation and exact incarnation-fenced stop via IPC v5, CLI and QML. See CONNECTION_LIFECYCLE.md. Public start and actual route readiness remain open.
