//! Adapter verifying IPC v2 HMAC admission proofs against `DaemonIncarnationVerifier`.
use crate::adapters::DaemonIncarnationVerifier;
use roxiproxy_core::providers::models::{
    DaemonAdmissionTranscript, DaemonIncarnationChallenge, DaemonIncarnationProof,
    FileIdentityStamp,
};
use roxiproxy_ipc::dto::{DaemonAdmissionProofDto, NetworkHelperRefusalCode};
use std::path::PathBuf;

fn decode_fixed<const N: usize>(hex_str: &str) -> Result<[u8; N], NetworkHelperRefusalCode> {
    let bytes = hex::decode(hex_str).map_err(|_| NetworkHelperRefusalCode::InvalidRequest)?;
    bytes
        .try_into()
        .map_err(|_| NetworkHelperRefusalCode::InvalidRequest)
}

/// Convert a validated `DaemonAdmissionProofDto` into the core cryptographic
/// challenge, transcript, and proof structs consumed by `DaemonIncarnationVerifier`.
pub fn decode_v2_admission(
    slot: u64,
    generation: u64,
    dto: &DaemonAdmissionProofDto,
) -> Result<
    (
        DaemonIncarnationChallenge,
        DaemonAdmissionTranscript,
        DaemonIncarnationProof,
    ),
    NetworkHelperRefusalCode,
> {
    if slot == 0 || generation == 0 || !dto.validate() {
        return Err(NetworkHelperRefusalCode::InvalidRequest);
    }
    let incarnation_id = decode_fixed::<32>(&dto.incarnation_id_hex)?;
    let nonce = decode_fixed::<32>(&dto.challenge_nonce_hex)?;
    let tag = decode_fixed::<32>(&dto.tag_hex)?;
    let boot_id = decode_fixed::<16>(&dto.boot_id_hex)?;
    if incarnation_id == [0u8; 32] || nonce == [0u8; 32] {
        return Err(NetworkHelperRefusalCode::IncarnationRejected);
    }
    let challenge = DaemonIncarnationChallenge {
        nonce,
        slot,
        generation,
    };
    let transcript = DaemonAdmissionTranscript {
        boot_id,
        slot,
        generation,
        application_id: dto.application_id.clone(),
        application_revision: dto.application_revision,
        group_id: dto.group_id.clone(),
        group_revision: dto.group_revision,
        profile_id: dto.profile_id.clone(),
        profile_revision: dto.profile_revision,
        identity_review_digest: dto.identity_review_digest.clone(),
        instance_fingerprint: dto.instance_fingerprint.clone(),
        expanded_argv_digest: dto.expanded_argv_digest.clone(),
        real_executable_path: PathBuf::from(&dto.real_executable_path),
        real_executable_stamp: dto.real_executable_stamp.clone(),
        bridge_digest: dto.bridge_digest.clone(),
    };
    let proof = DaemonIncarnationProof {
        incarnation_id,
        challenge_nonce: nonce,
        tag,
    };
    Ok((challenge, transcript, proof))
}

/// Verify an IPC v2 admission proof against the live daemon incarnation,
/// executable stamp pin, argv digest, and single-use HMAC replay ledger.
pub fn verify_v2_provision_admission(
    verifier: &DaemonIncarnationVerifier,
    slot: u64,
    generation: u64,
    dto: &DaemonAdmissionProofDto,
    expected_executable_stamp: &FileIdentityStamp,
    expected_argv_digest: &str,
) -> Result<(), NetworkHelperRefusalCode> {
    if &dto.real_executable_stamp != expected_executable_stamp {
        return Err(NetworkHelperRefusalCode::ExecutableRejected);
    }
    if dto.expanded_argv_digest != expected_argv_digest {
        return Err(NetworkHelperRefusalCode::InvalidRequest);
    }
    let (challenge, transcript, proof) = decode_v2_admission(slot, generation, dto)?;
    if dto.incarnation_id_hex != hex::encode(verifier.expected_metadata().incarnation_id) {
        return Err(NetworkHelperRefusalCode::IncarnationRejected);
    }
    verifier
        .verify_challenge_proof(&challenge, &transcript, &proof)
        .map_err(|_| NetworkHelperRefusalCode::IncarnationRejected)
}

/// Verify an IPC v2 admission proof for `ActivateAnchoredRoute`, binding the
/// proof's `bridge_digest`, `profile_id`, and `profile_revision` directly to the
/// caller-supplied provider bridge binding.
pub fn verify_v2_activate_admission(
    verifier: &DaemonIncarnationVerifier,
    slot: u64,
    generation: u64,
    dto: &DaemonAdmissionProofDto,
    bridge_profile_id: &str,
    bridge_profile_revision: u64,
    bridge_digest: &str,
) -> Result<(), NetworkHelperRefusalCode> {
    if dto.profile_id != bridge_profile_id || dto.profile_revision != bridge_profile_revision {
        return Err(NetworkHelperRefusalCode::RevisionStale);
    }
    if dto.bridge_digest != bridge_digest {
        return Err(NetworkHelperRefusalCode::InvalidRequest);
    }
    let (challenge, transcript, proof) = decode_v2_admission(slot, generation, dto)?;
    if dto.incarnation_id_hex != hex::encode(verifier.expected_metadata().incarnation_id) {
        return Err(NetworkHelperRefusalCode::IncarnationRejected);
    }
    verifier
        .verify_challenge_proof(&challenge, &transcript, &proof)
        .map_err(|_| NetworkHelperRefusalCode::IncarnationRejected)
}
