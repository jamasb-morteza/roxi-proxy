//! Namespace-local, deny-only recovery guard. No host routing, no table
//! deletion, no rule replacement, no caller-supplied commands.
use super::host_attestation::PinnedNetwork;
use crate::contracts::BackendError;
use serde_json::Value;
use std::{
    io::Write,
    os::fd::AsRawFd,
    process::{Command, Output, Stdio},
};

impl PinnedNetwork {
    pub(crate) fn command(
        &self,
        program: &str,
        args: &[&str],
        input: Option<&str>,
    ) -> Result<Output, BackendError> {
        self.verify()?;
        // Use the still-open namespace descriptor, not a recycled target PID.
        // nsenter fails if the descriptor is not a network namespace.
        let target = format!(
            "--net=/proc/{}/fd/{}",
            std::process::id(),
            self.file.as_raw_fd()
        );
        let mut command = Command::new("/usr/bin/timeout");
        command
            .args([
                "--kill-after=1s",
                "4s",
                "/usr/bin/nsenter",
                &target,
                "--",
                program,
            ])
            .args(args)
            .env_clear()
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if input.is_some() {
            command.stdin(Stdio::piped());
        } else {
            command.stdin(Stdio::null());
        }
        let mut child = command.spawn().map_err(|_| BackendError)?;
        if let Some(script) = input
            && child
                .stdin
                .take()
                .ok_or(BackendError)?
                .write_all(script.as_bytes())
                .is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(BackendError);
        }
        let output = child.wait_with_output().map_err(|_| BackendError)?;
        self.verify()?;
        if output.stdout.len() > 1024 * 1024 || output.stderr.len() > 64 * 1024 {
            return Err(BackendError);
        }
        Ok(output)
    }

    pub(crate) fn nft_json(&self, args: &[&str]) -> Result<Value, BackendError> {
        let mut full = vec!["-j"];
        full.extend_from_slice(args);
        let out = self.command("/usr/bin/nft", &full, None)?;
        if !out.status.success() {
            return Err(BackendError);
        }
        serde_json::from_slice(&out.stdout).map_err(|_| BackendError)
    }

    fn guard_table_present(&self, name: &str) -> Result<bool, BackendError> {
        let tables = self.nft_json(&["list", "tables"])?;
        let entries = tables["nftables"].as_array().ok_or(BackendError)?;
        let mut found = false;
        for entry in entries {
            if entry.get("metainfo").is_some() {
                continue;
            }
            let table = entry.get("table").ok_or(BackendError)?;
            let family = table["family"].as_str().ok_or(BackendError)?;
            let table_name = table["name"].as_str().ok_or(BackendError)?;
            if family == "inet" && table_name == name {
                if found {
                    return Err(BackendError);
                }
                found = true;
            }
        }
        Ok(found)
    }

    pub(crate) fn verified_guard_handle(&self, marker: &str) -> Result<Option<u64>, BackendError> {
        let name = guard_table_name(marker)?;
        if !self.guard_table_present(&name)? {
            return Ok(None);
        }
        let table = self.nft_json(&["list", "table", "inet", &name])?;
        validate_guard(&table, &name, marker).map(Some)
    }

    pub(crate) fn quarantine(&self, marker: &str) -> Result<(), BackendError> {
        let name = guard_table_name(marker)?;
        if !self.guard_table_present(&name)? {
            // Exclusive creation in one nftables transaction. Never flush
            // or replace existing tables, even if a concurrent create wins.
            let mut script = format!("create table inet {name} {{ comment \"{marker}\"; }}\n");
            for hook in ["input", "output", "forward"] {
                script.push_str(&format!("add chain inet {name} {hook} {{ type filter hook {hook} priority -300; policy drop; }}\n"));
            }
            if !self
                .command("/usr/bin/nft", &["-f", "-"], Some(&script))?
                .status
                .success()
            {
                return Err(BackendError);
            }
        }
        let table = self.nft_json(&["list", "table", "inet", &name])?;
        validate_guard(&table, &name, marker).map(|_| ())
    }
}

fn guard_table_name(marker: &str) -> Result<String, BackendError> {
    let suffix = marker.strip_prefix("rp1-").ok_or(BackendError)?;
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BackendError);
    }
    Ok(format!("rp_recover_{suffix}"))
}

fn validate_guard(snapshot: &Value, name: &str, marker: &str) -> Result<u64, BackendError> {
    let entries = snapshot["nftables"].as_array().ok_or(BackendError)?;
    let mut table_handle = None;
    let mut hooks = std::collections::BTreeSet::new();
    for entry in entries {
        let object = entry.as_object().ok_or(BackendError)?;
        if object.len() != 1 {
            return Err(BackendError);
        }
        if entry.get("metainfo").is_some() {
            continue;
        }
        if let Some(table) = entry.get("table") {
            let handle = table["handle"].as_u64().ok_or(BackendError)?;
            if table_handle.is_some()
                || table["family"] != "inet"
                || table["name"] != name
                || table["comment"] != marker
                || table
                    .as_object()
                    .ok_or(BackendError)?
                    .keys()
                    .any(|key| !["family", "name", "comment", "handle"].contains(&key.as_str()))
            {
                return Err(BackendError);
            }
            table_handle = Some(handle);
        } else if let Some(chain) = entry.get("chain") {
            let hook = chain["hook"].as_str().ok_or(BackendError)?;
            if !["input", "output", "forward"].contains(&hook)
                || !hooks.insert(hook)
                || chain["family"] != "inet"
                || chain["table"] != name
                || chain["name"] != hook
                || chain["type"] != "filter"
                || chain["prio"] != -300
                || chain["policy"] != "drop"
                || chain["handle"].as_u64().is_none()
                || chain.as_object().ok_or(BackendError)?.keys().any(|key| {
                    ![
                        "family", "table", "name", "type", "hook", "prio", "policy", "handle",
                    ]
                    .contains(&key.as_str())
                })
            {
                return Err(BackendError);
            }
        } else {
            // No rules, sets, extra chains or unknown objects.
            return Err(BackendError);
        }
    }
    match (table_handle, hooks.len()) {
        (Some(handle), 3) => Ok(handle),
        _ => Err(BackendError),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::host_attestation::{identity, ns_identity};
    use std::{fs::File, path::Path, process::Child, thread, time::Duration};

    const MARKER: &str = "rp1-0123456789abcdef0123456789abcdef";
    const NAME: &str = "rp_recover_0123456789abcdef0123456789abcdef";

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    #[ignore = "requires explicitly isolated mapped user/network namespace"]
    fn actual_private_namespace_quarantine_and_foreign_collision() {
        let mapping = std::fs::read_to_string("/proc/self/uid_map").unwrap();
        let fields: Vec<_> = mapping.split_whitespace().collect();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0], "0");
        assert_ne!(fields[1], "0");
        assert_eq!(fields[2], "1");
        for kind in ["net", "user"] {
            let current = std::fs::read_link(format!("/proc/self/ns/{kind}")).unwrap();
            assert_ne!(
                current.to_string_lossy(),
                std::env::var(format!("ROXI_QA_PARENT_{}", kind.to_uppercase())).unwrap()
            );
        }
        let outer = ns_identity(Path::new("/proc/self/ns/net")).unwrap();
        let mut child = ChildGuard(
            Command::new("/usr/bin/unshare")
                .args(["--net", "/usr/bin/sleep", "60"])
                .spawn()
                .unwrap(),
        );
        let child_path = format!("/proc/{}/ns/net", child.0.id());
        let mut network = None;
        for _ in 0..100 {
            if let Ok(file) = File::open(&child_path) {
                let id = identity(&file).unwrap();
                if id != outer {
                    network = Some(PinnedNetwork::capture(file, id, &[outer]).unwrap());
                    break;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        let network = network.expect("private namespace ready");
        assert!(
            network
                .command("/usr/bin/ip", &["link", "set", "lo", "up"], None)
                .unwrap()
                .status
                .success()
        );
        let ping = |address: &str| {
            network
                .command("/usr/bin/ping", &["-c1", "-W1", address], None)
                .unwrap()
                .status
                .success()
        };
        assert!(ping("127.0.0.1"));
        assert!(ping("::1"));
        // A real socket exchange in the private namespace, not a mock
        // or a command-status-only assertion. Python is QA-only.
        let transport = |family: &str, protocol: &str| {
            let code = r#"
import socket, sys
family = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
kind = socket.SOCK_STREAM if sys.argv[2] == "tcp" else socket.SOCK_DGRAM
host = "::1" if family == socket.AF_INET6 else "127.0.0.1"
with socket.socket(family, kind) as server, socket.socket(family, kind) as client:
    server.settimeout(.4)
    client.settimeout(.4)
    server.bind((host, 0))
    address = server.getsockname()
    try:
        if kind == socket.SOCK_STREAM:
            server.listen(1)
            client.connect(address)
            peer, _ = server.accept()
            with peer:
                client.sendall(b"roxiproxy")
                assert peer.recv(64) == b"roxiproxy"
        else:
            client.sendto(b"roxiproxy", address)
            assert server.recvfrom(64)[0] == b"roxiproxy"
    except (TimeoutError, OSError):
        sys.exit(42)
"#;
            let out = network
                .command(
                    "/usr/bin/python3",
                    &["-I", "-c", code, family, protocol],
                    None,
                )
                .unwrap();
            assert!(
                matches!(out.status.code(), Some(0 | 42)),
                "unexpected QA error: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            out.status.success()
        };
        for family in ["4", "6"] {
            for protocol in ["tcp", "udp"] {
                assert!(transport(family, protocol));
            }
        }

        // An existing foreign object must not be changed, even at our name.
        let foreign = format!(
            "create table inet {NAME} {{ comment \"foreign\"; }}\ncreate table inet rp_foreign\n"
        );
        assert!(
            network
                .command("/usr/bin/nft", &["-f", "-"], Some(&foreign))
                .unwrap()
                .status
                .success()
        );
        let before = network.nft_json(&["list", "table", "inet", NAME]).unwrap();
        assert!(network.quarantine(MARKER).is_err());
        assert_eq!(
            network.nft_json(&["list", "table", "inet", NAME]).unwrap(),
            before
        );
        assert!(ping("127.0.0.1"));
        // Test harness, not recovery backend, removes the deliberate collision.
        assert!(
            network
                .command("/usr/bin/nft", &["delete", "table", "inet", NAME], None)
                .unwrap()
                .status
                .success()
        );
        let unrelated = network
            .nft_json(&["list", "table", "inet", "rp_foreign"])
            .unwrap();
        network.quarantine(MARKER).unwrap();
        let guard = network.nft_json(&["list", "table", "inet", NAME]).unwrap();
        network.quarantine(MARKER).unwrap();
        assert_eq!(
            network.nft_json(&["list", "table", "inet", NAME]).unwrap(),
            guard
        );
        assert_eq!(
            network
                .nft_json(&["list", "table", "inet", "rp_foreign"])
                .unwrap(),
            unrelated
        );
        assert!(!ping("127.0.0.1"));
        assert!(!ping("::1"));
        for family in ["4", "6"] {
            for protocol in ["tcp", "udp"] {
                assert!(!transport(family, protocol));
            }
        }

        assert!(
            network
                .command(
                    "/usr/bin/nft",
                    &["add", "rule", "inet", NAME, "output", "accept"],
                    None
                )
                .unwrap()
                .status
                .success()
        );
        let changed = network.nft_json(&["list", "table", "inet", NAME]).unwrap();
        assert!(network.quarantine(MARKER).is_err());
        assert_eq!(
            network.nft_json(&["list", "table", "inet", NAME]).unwrap(),
            changed
        );
        // A missing guard can be re-created, exclusively, from the pinned
        // namespace handle. The harness explicitly removes the changed guard.
        assert!(
            network
                .command("/usr/bin/nft", &["delete", "table", "inet", NAME], None)
                .unwrap()
                .status
                .success()
        );
        network.quarantine(MARKER).unwrap();
        assert!(!transport("4", "tcp"));
        assert!(!transport("6", "udp"));
        // The descriptor, not the old PID, keeps the namespace alive for
        // recovery after the owner has exited.
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        network.quarantine(MARKER).unwrap();
        assert_eq!(
            network
                .nft_json(&["list", "table", "inet", "rp_foreign"])
                .unwrap(),
            unrelated
        );
        // No table is created in the controller namespace.
        let outer_tables = Command::new("/usr/bin/nft")
            .args(["list", "tables"])
            .output()
            .unwrap();
        assert!(outer_tables.status.success());
        assert!(!String::from_utf8_lossy(&outer_tables.stdout).contains(NAME));
    }
}
