# RP-04C.02 — supervised OpenSSH dynamic forwarding (Linux development)

The OpenSSH adapter uses the existing daemon supervisor, not a second background
service or arbitrary command runner. A typed SSH launch creates an independent
IPv4 loopback SOCKS5 listener with dynamic port allocation, shared global
instance limit, owned-child PID/socket checks, bounded restart, stop and cleanup.
The installed /usr/bin/ssh is explicitly treated as an OS-provided executable,
not a signed managed engine. The file and ancestors must be root-owned and not
group/world writable; symlinks and privilege bits are rejected. No PATH search,
package installation or system configuration change. The instance version field
is the provenance marker "system", not a verified OpenSSH version.

## Credential contract and trust
The existing encrypted profile vault stores a strict JSON object:
- username: explicit bounded SSH login name
- host_key: exact trusted "ssh-ed25519 BASE64" public key with no comments/options
- authentication: `{"kind":"private_key","path":"/absolute/private/key"}`,
  `{"kind":"agent","socket":"/absolute/agent/socket","identity":"ssh-ed25519 BASE64"}`,
  or `{"kind":"password","password":"..."}` (bounded non-empty UTF-8 up to 255 bytes, no control chars; encrypted in the vault, delivered via internal `roxiproxy-daemon --ssh-askpass` reading a `0600` single-link regular file inside the `0700` per-instance directory, never in `argv`/env/script, and wiped immediately on `endpoint_verified`). Host-key pinning (`StrictHostKeyChecking=yes`, `HostKeyAlgorithms=ssh-ed25519`) remains mandatory in all modes.

Pins must be obtained and verified out of band; there is no TOFU, automatic
acceptance, keyscan-based trust, or fallback to another host key. Ed25519
host pins and agent identities only in this slice. Private-key paths must
refer to owned regular single-link files, 0400/0600, bounded size; paths and
ancestors reject symlinks, unsafe ownership/permissions and expansion syntax.
The private key is not copied into runtime scratch or argv. Only its path is
passed. Agent mode requires an explicit owner-only Unix socket and exact
public identity; default/inherited agent and identity discovery are disabled
by the explicit launch configuration. No password prompts or interactive
passphrase handling; encrypted keys should be unlocked into a user-controlled
agent first. Key paths/agent paths are checked again on restart. The contract
assumes a trusted same-UID user and system package manager; no protection
against deliberate same-UID replacement during launch or arbitrary agent
impersonation by that UID.

Each instance writes only its pinned known_hosts and optional agent identity.pub
in an isolated 0700 runtime directory, files mode 0600. OpenSSH starts with
-F /dev/null, -N, -T, BatchMode, strict HostKeyChecking, explicit
UserKnownHostsFile, disabled global known_hosts, DNS trust and host-key updates,
explicit Ed25519 algorithm, no ProxyJump/ProxyCommand, no control multiplexing,
no forwarded agent/X11; for `private_key`/`agent` modes, passwords and
keyboard-interactive fallback are disabled (`BatchMode=yes`), while `password`
mode explicitly enables `password,keyboard-interactive` via `SSH_ASKPASS`
with `NumberOfPasswordPrompts=1` and `PubkeyAuthentication=no`. Local
forwarding is restricted to the configured dynamic loopback address.
ServerAliveInterval=5, ServerAliveCountMax=2; connect timeout 5s, startup
budget 8s. Default restart remains caller-controlled up to 3 with supervisor
backoff. Parent-death protection and owned child cleanup are reused.
No managed engine lease/fence is needed for system OpenSSH; OS package updates
are not controlled by RoxiProxy.

## Integration
start_saved_ssh reads the existing SQLite repository read-only, requires
explicit consent, matches the requested revision and decrypts only that
profile's credential. It captures the current profile snapshot; future edits
do not modify an already running instance or retry specification.
SshLaunch is a typed internal LaunchSpec and start_ssh uses the fixed
system executable. No IPC accepts arbitrary launch commands. Existing IPC v3
list/stop can represent openssh instances; updated client accepts this engine
identifier. Older strict v3 clients may reject a response containing openssh;
public profile-start IPC and negotiated compatibility strategy remain RP-04C.04.
The catalog exposes supervised_launch_implemented independently of
adapter_implemented, tunnel connector support and globally verified capabilities.
EndpointVerified indicates owned listening socket, not arbitrary destination
reachability. Probe through the exact SOCKS endpoint must remain separate
from general routing authorization. No production profile-start CLI/QML,
persisted health history or general readiness guarantee yet.

## Evidence
- 190 regular Rust tests passed, zero failed, eight ignored in default suite.
  Strict pinned credential and launch argument validation added to regular tests.
- Separate opt-in actual OpenSSH acceptance passed using installed OpenSSH
  10.6p2: temporary nonroot sshd, Ed25519 host/client keys, private ssh-agent,
  temporary encrypted SQLite profiles, explicit consent/revision rejection,
  two concurrent owned loopback endpoints, actual SOCKS5 CONNECT and byte echo
  over each authenticated SSH tunnel, wrong host pin and wrong client key
  rejected, controlled restart after killing one fixture client, independent
  stop, actual Unix IPC list/stop, clean private runtime and unchanged DB bytes.
  The server permits only the local fixture echo destination. No internet
  routes or production SSH connections were tested.
- Initial nonroot test failed because StrictModes rejected authorized_keys
  under /tmp. Corrected fixture location to a private 0700 directory under
  HOME; retained StrictModes. Temporary files/processes cleaned by fixture.
- Locked offline build, strict Clippy, formatting and git diff check passed.
  Debug CLI 63944680 bytes and daemon 65632568 bytes remain below individual
  64 MiB signed artifact cap. Release size optimization remains RP-08.

Reproduce regular tests:
    cd core && cargo test --workspace --locked --offline

Reproduce real local SSH fixture (nonroot, OpenSSH and agent installed,
secure HOME):
    cargo test --locked --offline -p roxiproxy-daemon --test ssh_supervisor actual_ssh_key_agent_host_pin_and_lifecycle -- --ignored --nocapture

## Remaining
Public profile-start IPC, end-to-end TLS probe through SSH, detailed typed
auth/host-key failure classification (child stderr currently discarded),
additional host-key algorithms, credential import/UI, agent forwarding policy
review, live external SSH and app routing acceptance remain open. No changes
to active legacy plugin, ~/.ssh, host sshd service, or system packages.
