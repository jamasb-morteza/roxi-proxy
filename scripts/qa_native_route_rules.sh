#!/usr/bin/env bash
# Isolated kernel QA for RP-06E (F-053). Exercises deterministic route-rule
# enforcement inside a private mount/user/network namespace with delegated
# cgroup v2 scopes (no host root required):
#   - Global mode with dual-stack LAN bypass, Iran/country CIDR bypass, explicit
#     fail-closed Block rules, and EngineBypass outranking Block
#   - Per-app cgroup split-tunneling (Exclude to direct & Include overriding Iran)
#   - DNS routing strategies: ProviderOnly (zero DNS leak), SplitByRule, BlockAll
#   - IncludeOnly mode (unmatched direct, explicit dual-stack Include via provider)
#   - Clean teardown preserving unrelated foreign nftables tables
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
    --exact actions::route_rules_enforcement::tests::actual_route_rules_split_tunnel_iran_local_dns_and_include_only \
    --ignored --nocapture
