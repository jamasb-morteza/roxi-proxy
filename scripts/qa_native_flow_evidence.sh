#!/usr/bin/env bash
# Explicitly isolated kernel acceptance. Never run as host root.
set -euo pipefail
if [[ "$(id -u)" == 0 ]]; then
    echo "Run this fixture as an ordinary user, not host root." >&2
    exit 1
fi
root="$(cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root/core"
manifest="$(mktemp)"
trap 'rm -f -- "$manifest"' EXIT
cargo test -p roxiproxy-network-helper --test flow_evidence \
    --locked --offline --no-run --message-format=json > "$manifest"
binary="$(python3 - "$manifest" <<'PY'
import json
import sys
with open(sys.argv[1]) as manifest:
    for line in manifest:
        item = json.loads(line)
        if item.get("reason") == "compiler-artifact" and item["target"]["name"] == "flow_evidence" and item.get("executable"):
            print(item["executable"])
            break
    else:
        raise SystemExit("Missing flow_evidence test executable")
PY
)"
export ROXI_QA_PARENT_NET="$(readlink /proc/self/ns/net)"
export ROXI_QA_PARENT_USER="$(readlink /proc/self/ns/user)"
timeout --kill-after=5s 90s unshare --user --map-root-user --net \
    --fork --kill-child=SIGKILL "$binary" \
    --ignored --nocapture --test-threads=1
