#!/usr/bin/env bash
# Isolated kernel QA for RP-06B.06B.03D. Exercises reviewed-executable launch
# confinement (InterpreterWithPayload + DirectElf via /proc/self/fd), managed
# launcher & RP-05D private env isolation, exact live daemon incarnation HMAC
# attestation + same-UID spoofing refusals + SIGKILL mid-session, mid-session
# bridge/SQLite revision revocation, dual-stack selected-provider traffic with
# zero direct bypass, and foreign scope member preservation inside a fresh
# private mount/user/network namespace; no host root required.
set -euo pipefail
if [[ "$(id -u)" == 0 ]]; then
    echo "Run as an ordinary development user, never host root." >&2
    exit 1
fi
root="$(cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root/core"
cargo build -p roxiproxy-network-helper --example confined_exec_gate --locked --offline
gate_bin="$PWD/target/debug/examples/confined_exec_gate"
manifest="$(mktemp)"
trap 'rm -f -- "$manifest"' EXIT
cargo test -p roxiproxy-network-helper --lib --locked --offline \
    --no-run --message-format=json > "$manifest"
binary="$(python3 - "$manifest" <<'PY'
import json
import sys
with open(sys.argv[1]) as source:
    for line in source:
        item = json.loads(line)
        if item.get("reason") == "compiler-artifact" and item["target"]["name"] == "roxiproxy_network_helper" and item.get("executable"):
            print(item["executable"])
            break
    else:
        raise SystemExit("Missing helper test executable")
PY
)"
export ROXI_QA_CONFINED_GATE_BIN="$gate_bin"
export ROXI_QA_PARENT_NET="$(readlink /proc/self/ns/net)"
export ROXI_QA_PARENT_USER="$(readlink /proc/self/ns/user)"
export ROXI_QA_PARENT_MOUNT="$(readlink /proc/self/ns/mnt)"
systemd-run --user --scope -p Delegate=yes \
    /usr/bin/timeout --kill-after=5s 120s /usr/bin/unshare \
    --user --map-root-user --net --mount --propagation private \
    --fork --kill-child=SIGKILL "$binary" \
    --exact actions::confined_launch::tests::actual_confined_reviewed_app_launch_daemon_incarnation_and_revocation \
    --ignored --nocapture
