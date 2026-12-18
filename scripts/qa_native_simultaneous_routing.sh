#!/usr/bin/env bash
# Isolated kernel QA for RP-06C.01 (F-051). Exercises standalone whole-device routing
# without app detection, engine recursion bypass, simultaneous 4-scope coexistence
# (App A, Group B, Whole-Device, Engine Bypass + LAN & Loopback exceptions),
# IPv4/IPv6/TCP/UDP/DNS/QUIC fail-closed capability verdicts with zero silent direct
# fallback, isolated per-scope revocation without disrupting other active scopes,
# and clean teardown preserving foreign nftables tables/routes inside a private
# mount/user/network namespace; no host root required.
set -euo pipefail
if [[ "$(id -u)" == 0 ]]; then
    echo "Run as an ordinary development user, never host root." >&2
    exit 1
fi
root="$(cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root/core"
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
export ROXI_QA_PARENT_NET="$(readlink /proc/self/ns/net)"
export ROXI_QA_PARENT_USER="$(readlink /proc/self/ns/user)"
export ROXI_QA_PARENT_MOUNT="$(readlink /proc/self/ns/mnt)"
systemd-run --user --scope -p Delegate=yes \
    /usr/bin/timeout --kill-after=5s 120s /usr/bin/unshare \
    --user --map-root-user --net --mount --propagation private \
    --fork --kill-child=SIGKILL "$binary" \
    --exact actions::multi_scope_routing::tests::actual_simultaneous_app_group_whole_device_and_engine_bypass_routing \
    --ignored --nocapture
