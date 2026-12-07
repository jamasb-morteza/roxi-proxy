use crate::{
    MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES,
    adapters::{is_linux_x86_64_executable, read_bounded},
    dto::ReleaseManifest,
    errors::ReleaseError,
    models::{TrustPolicy, VerifiedArtifact, VerifiedRelease},
};
use ring::{digest, signature};
use std::path::Path;

pub fn verify_release(
    directory: &Path,
    policy: &TrustPolicy,
) -> Result<VerifiedRelease, ReleaseError> {
    let manifest_bytes = read_bounded(&directory.join("release.json"), MAX_MANIFEST_BYTES)?;
    let sig = read_bounded(&directory.join("release.sig"), 128)?;
    let signature_bytes = hex::decode(&sig).map_err(|_| ReleaseError::InvalidEncoding)?;
    if signature_bytes.len() != 64 {
        return Err(ReleaseError::InvalidEncoding);
    }
    signature::UnparsedPublicKey::new(&signature::ED25519, policy.public_key)
        .verify(&manifest_bytes, &signature_bytes)
        .map_err(|_| ReleaseError::BadSignature)?;
    let manifest: ReleaseManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|_| ReleaseError::InvalidManifest)?;
    if manifest.schema_version != 1 || manifest.product != "RoxiProxy" {
        return Err(ReleaseError::UnsupportedManifest);
    }
    let version =
        semver::Version::parse(&manifest.version).map_err(|_| ReleaseError::VersionMismatch)?;
    if version != policy.expected_version {
        return Err(ReleaseError::VersionMismatch);
    }
    if manifest.key_id != policy.key_id() {
        return Err(ReleaseError::KeyMismatch);
    }
    if manifest.target != "linux-x86_64" || manifest.target != policy.expected_target {
        return Err(ReleaseError::TargetMismatch);
    }
    if policy.ipc_min == 0
        || manifest.ipc_min == 0
        || manifest.ipc_min > manifest.ipc_max
        || policy.ipc_min > policy.ipc_max
        || manifest.ipc_min > policy.ipc_max
        || manifest.ipc_max < policy.ipc_min
    {
        return Err(ReleaseError::IncompatibleIpc);
    }
    if manifest.artifacts.len() != 2 {
        return Err(ReleaseError::InvalidArtifact);
    }
    // Fixed artifact names, exactly once each, and bounded size before opening any payload.
    for expected in ["roxiproxy", "roxiproxy-daemon"] {
        if manifest
            .artifacts
            .iter()
            .filter(|a| a.name == expected)
            .count()
            != 1
        {
            return Err(ReleaseError::InvalidArtifact);
        }
    }
    for a in &manifest.artifacts {
        if a.size == 0
            || a.size > MAX_ARTIFACT_BYTES
            || a.sha256.len() != 64
            || !a
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ReleaseError::InvalidArtifact);
        }
    }
    let mut artifacts = Vec::new();
    for a in manifest.artifacts {
        let bytes = read_bounded(&directory.join(&a.name), a.size)?;
        if bytes.len() as u64 != a.size {
            return Err(ReleaseError::ArtifactSize(a.name));
        }
        let hash = hex::encode(digest::digest(&digest::SHA256, &bytes));
        if hash != a.sha256 {
            return Err(ReleaseError::ArtifactHash(a.name));
        }
        if !is_linux_x86_64_executable(&bytes) {
            return Err(ReleaseError::ArtifactFormat(a.name));
        }
        artifacts.push(VerifiedArtifact {
            name: a.name,
            sha256: hash,
            bytes,
        });
    }
    Ok(VerifiedRelease {
        version: manifest.version,
        target: manifest.target,
        key_id: manifest.key_id,
        artifacts,
        manifest_bytes,
        signature_bytes: sig,
    })
}
