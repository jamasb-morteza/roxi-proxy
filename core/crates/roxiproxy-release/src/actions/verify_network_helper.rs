use crate::{
    MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES,
    adapters::{is_linux_x86_64_executable, read_bounded},
    dto::NetworkHelperManifest,
    errors::ReleaseError,
    models::{NetworkHelperTrustPolicy, VerifiedNetworkHelper},
};
use ring::{digest, signature};
use std::path::Path;

pub const NETWORK_HELPER_BINARY_NAME: &str = "roxiproxy-network-helper";
pub const NETWORK_HELPER_PRODUCT: &str = "RoxiProxy Network Helper";

/// Verify a separately signed network-helper package (`network-helper.json` +
/// `network-helper.sig` + `roxiproxy-network-helper`) before reading ELF bytes.
pub fn verify_network_helper(
    directory: &Path,
    policy: &NetworkHelperTrustPolicy,
) -> Result<VerifiedNetworkHelper, ReleaseError> {
    let manifest_bytes = read_bounded(&directory.join("network-helper.json"), MAX_MANIFEST_BYTES)?;
    let sig = read_bounded(&directory.join("network-helper.sig"), 128)?;
    let signature_bytes = hex::decode(&sig).map_err(|_| ReleaseError::InvalidEncoding)?;
    if signature_bytes.len() != 64 {
        return Err(ReleaseError::InvalidEncoding);
    }
    signature::UnparsedPublicKey::new(&signature::ED25519, policy.public_key)
        .verify(&manifest_bytes, &signature_bytes)
        .map_err(|_| ReleaseError::BadSignature)?;

    let manifest: NetworkHelperManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|_| ReleaseError::InvalidManifest)?;
    if manifest.schema_version != 1 || manifest.product != NETWORK_HELPER_PRODUCT {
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
    if policy.expected_helper_ipc_version == 0
        || manifest.helper_ipc_version == 0
        || manifest.helper_ipc_version != policy.expected_helper_ipc_version
    {
        return Err(ReleaseError::IncompatibleIpc);
    }

    let a = &manifest.artifact;
    if a.name != NETWORK_HELPER_BINARY_NAME
        || a.size == 0
        || a.size > MAX_ARTIFACT_BYTES
        || a.sha256.len() != 64
        || !a
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ReleaseError::InvalidArtifact);
    }

    let bytes = read_bounded(&directory.join(NETWORK_HELPER_BINARY_NAME), a.size)?;
    if bytes.len() as u64 != a.size {
        return Err(ReleaseError::ArtifactSize(a.name.clone()));
    }
    let hash = hex::encode(digest::digest(&digest::SHA256, &bytes));
    if hash != a.sha256 {
        return Err(ReleaseError::ArtifactHash(a.name.clone()));
    }
    if !is_linux_x86_64_executable(&bytes) {
        return Err(ReleaseError::ArtifactFormat(a.name.clone()));
    }

    Ok(VerifiedNetworkHelper {
        version: manifest.version,
        target: manifest.target,
        key_id: manifest.key_id,
        helper_ipc_version: manifest.helper_ipc_version,
        binary: bytes,
        sha256: hash,
        manifest_bytes,
        signature_bytes: sig,
    })
}
