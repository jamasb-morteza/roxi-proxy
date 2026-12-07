use crate::{
    MAX_MANIFEST_BYTES,
    adapters::{is_linux_x86_64_executable, read_bounded},
    dto::EngineManifest,
    errors::ReleaseError,
    models::{EngineTrust, VerifiedEngine},
};
use ring::{digest, signature};
use std::path::Path;

/// A separately signed, single executable engine package (not a Core release or upstream archive).
/// Cap accounts for observed sing-box binaries over 64 MiB without changing Core's release limit.
pub const MAX_ENGINE_BYTES: u64 = 128 * 1024 * 1024;
fn verified_manifest(
    directory: &Path,
    trust: &EngineTrust,
) -> Result<(EngineManifest, Vec<u8>, Vec<u8>), ReleaseError> {
    let manifest = read_bounded(&directory.join("engine.json"), MAX_MANIFEST_BYTES)?;
    let signature_bytes = read_bounded(&directory.join("engine.sig"), 128)?;
    let sig = hex::decode(&signature_bytes).map_err(|_| ReleaseError::InvalidEncoding)?;
    if sig.len() != 64 {
        return Err(ReleaseError::InvalidEncoding);
    }
    signature::UnparsedPublicKey::new(&signature::ED25519, trust.public_key)
        .verify(&manifest, &sig)
        .map_err(|_| ReleaseError::BadSignature)?;
    let parsed: EngineManifest =
        serde_json::from_slice(&manifest).map_err(|_| ReleaseError::InvalidManifest)?;
    if parsed.schema_version != 1 || parsed.product != "RoxiProxy Engine" {
        return Err(ReleaseError::UnsupportedManifest);
    }
    if parsed.engine != trust.engine || parsed.artifact.name != trust.engine.name() {
        return Err(ReleaseError::InvalidArtifact);
    }
    if parsed.version != trust.version.to_string() {
        return Err(ReleaseError::VersionMismatch);
    }
    if parsed.key_id != trust.key_id() {
        return Err(ReleaseError::KeyMismatch);
    }
    if parsed.target != "linux-x86_64" {
        return Err(ReleaseError::TargetMismatch);
    }
    let a = &parsed.artifact;
    if a.size == 0
        || a.size > MAX_ENGINE_BYTES
        || a.sha256.len() != 64
        || !a
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ReleaseError::InvalidArtifact);
    }
    Ok((parsed, manifest, signature_bytes))
}
pub fn engine_artifact_size(directory: &Path, trust: &EngineTrust) -> Result<u64, ReleaseError> {
    Ok(verified_manifest(directory, trust)?.0.artifact.size)
}
pub fn verify_engine(
    directory: &Path,
    trust: &EngineTrust,
) -> Result<VerifiedEngine, ReleaseError> {
    let (parsed, manifest, signature_bytes) = verified_manifest(directory, trust)?;
    let a = parsed.artifact;
    let bytes = read_bounded(&directory.join(trust.engine.name()), a.size)?;
    if bytes.len() as u64 != a.size {
        return Err(ReleaseError::ArtifactSize(a.name));
    }
    if hex::encode(digest::digest(&digest::SHA256, &bytes)) != a.sha256 {
        return Err(ReleaseError::ArtifactHash(a.name));
    }
    if !is_linux_x86_64_executable(&bytes) {
        return Err(ReleaseError::ArtifactFormat(a.name));
    }
    Ok(VerifiedEngine {
        engine: trust.engine,
        version: trust.version.clone(),
        binary: bytes,
        manifest,
        signature: signature_bytes,
    })
}
