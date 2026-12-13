# RP-06D.04B — Privileged Per-Flow Attribution & Verified Egress

Date: 2026-12-13. Host: morteza-omarchi. Status: PARTIAL (real isolated kernel interface evidence; production privilege/egress gates remain open).

## Implemented scope

The network helper's Rust library now provides observe_fixture_flow. It is not published through the privileged service, daemon IPC, CLI or QML. The ordinary service's authorization and deny-only route gates are unchanged. The observer only accepts the existing mapped non-root user/private network namespace fixture context, with the fixed loopback, veth and TUN interface inventory, no default route and namespace/interface identity rechecks. It is not a host security boundary or arbitrary-packet-capture API.

- Select an established TCP or connected UDP socket from the actual same-UID/same-netns process tree with explicit root PID/start ticks, socket inode and kernel cookie. Require one observed FD owner and a unique established local/remote tuple in the namespace's socket inventory. Recheck process/executable identity, owner, tuple, cookie and namespace/interfaces after capture. Reject stale, ambiguous or missing evidence; do not infer exclusive ownership of all FDs outside the selected tree.
- Use the fixed system tcpdump executable and numeric exact outbound 5-tuple filter. Linux cooked v2 (SLL2) supplies the interface index and direction; independently correlate it with the inspected interface kind. No shell, interface-wide traffic attribution, application payload logging, packet file or persistent capture. Classic pcap headers are read into a bounded temporary memory buffer; snap length 44 for IPv4 or 64 for IPv6 covers SLL2/IP/ports, not application payload for supported header shapes.
- Capture begins after libpcap readiness. Limit 100–2000 ms and 64 records, bounded stdout/stderr, pidfd-fenced interruption and kill-on-drop. Recheck reported record count and kernel drops. IPv4 options/fragments, IPv6 extension/fragment headers, scoped/mapped IPv6 and unsupported packet formats are not certified. Unknown interface indices or malformed records fail closed.
- The report carries root and owner PID/start ticks, namespace inode, socket inode/cookie, protocol, exact tuple, requested duration, per-interface packet and observed IP length totals, capture status and explicit outcome. Interface activity is not a substitute for matching an individual flow.
- ExpectedInterfaceObserved is positive evidence from a bounded complete capture window. UnexpectedInterfaceObserved is positive evidence of a matching packet on a different interface. Inconclusive covers idle flows, loss, capture cap or incomplete observation; none constitutes a leak-free guarantee. Counts are observed L3 lengths (not user payload, actual wire bytes, or total app traffic). Provider egress remains explicitly unverified in every report. NAT/encapsulation and encrypted upstream legs require a separate independently owned relay/route correlation.

## Actual Linux acceptance

Run as an ordinary user from the repository root:

    ./scripts/qa_native_flow_evidence.sh

Requires mapped user/network namespaces, iproute2, tcpdump with LINUX_SLL2, nsenter, Python for disposable relay/TUN sink only, /dev/net/tun and existing locked Rust dependencies. The fixture refuses host root and initially requires an isolated namespace with loopback only. The test creates a disconnected pair of private namespaces joined by veth, and a real private TUN attached to a local sink. It does not create host links, routes, firewall changes, credentials, or internet connections.

Observed kernel acceptance (one representative final fixture run; packet counts vary with timing):

| Case | Observed packets | IP bytes | Result |
| --- | ---: | ---: | --- |
| TCP over loopback | 16 | 1024 | expected |
| UDP from actual child process over loopback | 18 | 630 | expected; unrelated simultaneous flow excluded |
| IPv4 UDP via veth | 16 | 560 | expected |
| IPv6 UDP via veth | 16 | 880 | expected |
| UDP to real TUN sink | 17 | 595 | expected |
| UDP capture limit | 64 | 2240 | inconclusive; limit reached |

- No kernel-reported packet drops in these positive observations. Exact same tuple with two connected UDP sockets was refused rather than attributed to either. Expected loopback for the real veth flows yielded UnexpectedInterfaceObserved (IPv4 and IPv6). Idle TCP yielded Inconclusive. Invalid root generation, unknown expected interface, foreign interface inventory and ordinary host context were refused.
- Parser regressions exercise exact tuple, outbound direction, malformed/truncated records, link type and wildcard validation.
- The TUN test proves actual packets were observed on a genuine TUN interface in the isolated kernel, not that any production app or remote provider uses a particular exit.
- No production helper permission elevation, root system service installation, live capture of the user's applications, app policy change, daemon restart or legacy deployment was performed. Rootless mapped-namespace capabilities suffice only for this fixture.

## Regression verification

- Full locked offline Rust workspace: 339 passed, zero failed, 17 default-ignored (including the new explicit isolated-kernel test).
- The new opt-in fixture was executed separately using the committed QA script and passed, including child traffic, duplicate tuple, wrong interface, idle, packet cap and foreign topology negatives.
- Cargo fmt check and workspace Clippy with -D warnings passed. Cargo.lock adds only the existing workspace core crate dependency to the helper; no new external package.
- Legacy plugin and installed services unchanged.

## Remaining production P0

RP-06B.06B.03 still blocks a production claim: durable nsfs anchor ownership, reviewed-executable confinement, authoritative scope/flow identity, production packet observation with reviewed least-privilege permissions, exact provider relay/connection ownership and transactional activation/withdrawal/reconciliation. Correlate managed app/child flows to actual physical/TUN and encrypted provider legs; verify IPv4/IPv6, UDP, DNS, bypass/leak negatives and restart/failover/revoke without exposing unrelated traffic. Follow with versioned IPC, QML, authenticated ChatGPT/Codex/Telegram acceptance and controlled deployment. Do not expose the fixture observer as a privileged arbitrary-PID/tuple command.
