//! Authenticated in-memory registration of a live `roxiproxy-daemon` incarnation
//! and its ephemeral HMAC secret (`RP-06B.07`).
//!
//! Same-UID `SO_PEERCRED` alone is NEVER accepted. Registration requires:
//! 1. `peer_uid == allowed_uid` (kernel `SO_PEERCRED`)
//! 2. `published.pid == peer_pid` (exact connecting process matches `incarnation.json`)
//! 3. `published.boot_id` matches live kernel boot ID
//! 4. `published.executable_path` matches canonical `expected_daemon_binary`
//! 5. `DaemonIncarnationVerifier::new` passes `/proc/<pid>/exe` stamp and live `daemon.lock` `flock`
//! 6. Ephemeral 32-byte secret is decoded into `Zeroizing` memory and never written to disk.
use crate::{
    adapters::DaemonIncarnationVerifier,
    dto::{DAEMON_HANDOFF_SCHEMA_VERSION, DaemonIncarnationRegistration},
};
use roxiproxy_core::providers::models::{
    DaemonIncarnationSecret, read_verified_incarnation_metadata,
};
use roxiproxy_ipc::dto::NetworkHelperRefusalCode;
use std::{fs, path::Path, sync::Arc};
use zeroize::Zeroizing;

pub struct RegisteredDaemonIncarnation {
    pub incarnation_id_hex: String,
    pub verifier: Arc<DaemonIncarnationVerifier>,
}

fn decode_secret_hex(
    secret_hex: &str,
) -> Result<DaemonIncarnationSecret, NetworkHelperRefusalCode> {
    if secret_hex.len() != 64
        || !secret_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(NetworkHelperRefusalCode::InvalidRequest);
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(secret_hex, raw.as_mut())
        .map_err(|_| NetworkHelperRefusalCode::InvalidRequest)?;
    DaemonIncarnationSecret::from_bytes(*raw).map_err(|_| NetworkHelperRefusalCode::InvalidRequest)
}

pub fn register_daemon_incarnation(
    peer_uid: u32,
    peer_pid: u32,
    allowed_uid: u32,
    daemon_runtime_dir: &Path,
    expected_daemon_binary: &Path,
    registration: &DaemonIncarnationRegistration,
    fixture: bool,
) -> Result<RegisteredDaemonIncarnation, NetworkHelperRefusalCode> {
    register_daemon_incarnation_detailed(
        peer_uid,
        peer_pid,
        allowed_uid,
        daemon_runtime_dir,
        expected_daemon_binary,
        registration,
        fixture,
    )
    .map_err(|(code, _)| code)
}

pub fn register_daemon_incarnation_detailed(
    peer_uid: u32,
    peer_pid: u32,
    allowed_uid: u32,
    daemon_runtime_dir: &Path,
    expected_daemon_binary: &Path,
    registration: &DaemonIncarnationRegistration,
    fixture: bool,
) -> Result<RegisteredDaemonIncarnation, (NetworkHelperRefusalCode, &'static str)> {
    if registration.schema_version != DAEMON_HANDOFF_SCHEMA_VERSION {
        return Err((
            NetworkHelperRefusalCode::VersionMismatch,
            "handoff schema version mismatch",
        ));
    }
    if peer_uid != allowed_uid || peer_pid == 0 || allowed_uid == 0 || allowed_uid == u32::MAX {
        return Err((
            NetworkHelperRefusalCode::IncarnationRejected,
            "peer uid or pid does not match allowed desktop user",
        ));
    }
    if !daemon_runtime_dir.is_absolute() || !expected_daemon_binary.is_absolute() {
        return Err((
            NetworkHelperRefusalCode::InvalidRequest,
            "daemon runtime dir or binary path is not absolute",
        ));
    }
    let secret = decode_secret_hex(&registration.secret_hex)
        .map_err(|code| (code, "ephemeral handoff secret is invalid"))?;
    let expected_owner = if fixture { 0 } else { allowed_uid };
    let metadata =
        read_verified_incarnation_metadata(daemon_runtime_dir, expected_owner).map_err(|_| {
            (
                NetworkHelperRefusalCode::IncarnationRejected,
                "incarnation metadata missing, unreadable, or invalid",
            )
        })?;
    if metadata.uid != allowed_uid || metadata.pid != peer_pid {
        return Err((
            NetworkHelperRefusalCode::IncarnationRejected,
            "incarnation metadata uid or pid mismatch",
        ));
    }
    let canonical_bin = fs::canonicalize(expected_daemon_binary).map_err(|_| {
        (
            NetworkHelperRefusalCode::ExecutableRejected,
            "expected daemon binary cannot be canonicalized",
        )
    })?;
    if canonical_bin != metadata.executable_path {
        return Err((
            NetworkHelperRefusalCode::ExecutableRejected,
            "expected daemon binary path differs from incarnation metadata",
        ));
    }
    let incarnation_id_hex = hex::encode(metadata.incarnation_id);
    let verifier = DaemonIncarnationVerifier::new(
        daemon_runtime_dir,
        expected_daemon_binary,
        metadata,
        secret,
        allowed_uid,
        fixture,
    )
    .map_err(|_| {
        (
            NetworkHelperRefusalCode::IncarnationRejected,
            "daemon incarnation verifier rejected live process or lock",
        )
    })?;
    Ok(RegisteredDaemonIncarnation {
        incarnation_id_hex,
        verifier: Arc::new(verifier),
    })
}
