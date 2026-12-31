use crate::{
    MAX_ARTIFACT_BYTES,
    actions::{
        MAX_ENGINE_BYTES, NETWORK_HELPER_BINARY_NAME, NETWORK_HELPER_PRODUCT, verify_engine,
        verify_network_helper, verify_release,
    },
    adapters::{is_linux_x86_64_executable, read_bounded},
    dto::{
        ArtifactEntry, EngineManifest, KeygenReport, NetworkHelperManifest, ReleaseManifest,
        SignedBundleReport,
    },
    errors::ReleaseError,
    models::{EngineKind, EngineTrust, NetworkHelperTrustPolicy, TrustPolicy},
};
use ring::{
    digest,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, bytes))
}

fn write_new_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), ReleaseError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(mode)
            .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn ensure_output_dir(output_dir: &Path) -> Result<(), ReleaseError> {
    match fs::symlink_metadata(output_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(ReleaseError::Input(std::io::Error::other(
                    "output path must be a real directory",
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(output_dir)?;
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

pub fn generate_signing_keypair(
    private_key_out: &Path,
    public_key_out: &Path,
) -> Result<KeygenReport, ReleaseError> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| ReleaseError::InvalidEncoding)?;
    let pair =
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| ReleaseError::InvalidEncoding)?;
    let public_bytes: [u8; 32] = pair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| ReleaseError::InvalidEncoding)?;
    let public_key_hex = hex::encode(public_bytes);
    let key_id = sha256_hex(&public_bytes);
    let private_hex = hex::encode(pkcs8.as_ref());

    if let Some(parent) = private_key_out.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_output_dir(parent)?;
    }
    if let Some(parent) = public_key_out.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_output_dir(parent)?;
    }
    write_new_file(private_key_out, private_hex.as_bytes(), 0o600)?;
    if let Err(err) = write_new_file(public_key_out, public_key_hex.as_bytes(), 0o644) {
        let _ = fs::remove_file(private_key_out);
        return Err(err);
    }

    Ok(KeygenReport {
        key_id,
        public_key_hex,
        private_key_path: private_key_out.display().to_string(),
        public_key_path: public_key_out.display().to_string(),
    })
}

fn load_private_key(path: &Path) -> Result<(Ed25519KeyPair, [u8; 32]), ReleaseError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ReleaseError::Input(std::io::Error::other(
                "private key must be a regular file",
            )));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(ReleaseError::UnsafeKeyPermissions);
        }
    }
    let raw = read_bounded(path, 512)?;
    let text = std::str::from_utf8(&raw).map_err(|_| ReleaseError::InvalidEncoding)?;
    let pkcs8 = hex::decode(text.trim()).map_err(|_| ReleaseError::InvalidEncoding)?;
    let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| ReleaseError::InvalidEncoding)?;
    let public_bytes: [u8; 32] = pair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| ReleaseError::InvalidEncoding)?;
    Ok((pair, public_bytes))
}

fn read_verified_elf(path: &Path, name: &str) -> Result<Vec<u8>, ReleaseError> {
    let bytes = read_bounded(path, MAX_ARTIFACT_BYTES)?;
    if bytes.is_empty() {
        return Err(ReleaseError::ArtifactSize(name.to_string()));
    }
    if !is_linux_x86_64_executable(&bytes) {
        return Err(ReleaseError::ArtifactFormat(name.to_string()));
    }
    Ok(bytes)
}

pub fn sign_core_release(
    cli_bin: &Path,
    daemon_bin: &Path,
    output_dir: &Path,
    private_key_path: &Path,
    version: &semver::Version,
) -> Result<SignedBundleReport, ReleaseError> {
    let (pair, public_key) = load_private_key(private_key_path)?;
    let cli_bytes = read_verified_elf(cli_bin, "roxiproxy")?;
    let daemon_bytes = read_verified_elf(daemon_bin, "roxiproxy-daemon")?;
    ensure_output_dir(output_dir)?;

    let policy = TrustPolicy {
        public_key,
        expected_version: version.clone(),
        expected_target: "linux-x86_64".into(),
        ipc_min: 1,
        ipc_max: 2,
    };
    let key_id = policy.key_id();

    let mut artifacts = vec![
        ArtifactEntry {
            name: "roxiproxy".into(),
            size: cli_bytes.len() as u64,
            sha256: sha256_hex(&cli_bytes),
        },
        ArtifactEntry {
            name: "roxiproxy-daemon".into(),
            size: daemon_bytes.len() as u64,
            sha256: sha256_hex(&daemon_bytes),
        },
    ];
    artifacts.sort_by(|a, b| a.name.cmp(&b.name));

    let manifest = ReleaseManifest {
        schema_version: 1,
        product: "RoxiProxy".into(),
        version: version.to_string(),
        key_id: key_id.clone(),
        target: "linux-x86_64".into(),
        ipc_min: 1,
        ipc_max: 2,
        artifacts: artifacts.clone(),
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|_| ReleaseError::InvalidManifest)?;
    let sig_hex = hex::encode(pair.sign(&manifest_bytes).as_ref());

    write_new_file(&output_dir.join("roxiproxy"), &cli_bytes, 0o755)?;
    write_new_file(&output_dir.join("roxiproxy-daemon"), &daemon_bytes, 0o755)?;
    write_new_file(&output_dir.join("release.json"), &manifest_bytes, 0o644)?;
    write_new_file(&output_dir.join("release.sig"), sig_hex.as_bytes(), 0o644)?;

    let mut sum_entries = vec![
        (sha256_hex(&manifest_bytes), "release.json"),
        (sha256_hex(sig_hex.as_bytes()), "release.sig"),
    ];
    for entry in &artifacts {
        sum_entries.push((entry.sha256.clone(), entry.name.as_str()));
    }
    sum_entries.sort_by(|a, b| a.1.cmp(b.1));
    let mut sums = String::new();
    for (digest_hex, name) in sum_entries {
        sums.push_str(&format!("{digest_hex}  {name}\n"));
    }
    write_new_file(&output_dir.join("SHA256SUMS"), sums.as_bytes(), 0o644)?;

    verify_release(output_dir, &policy)?;

    Ok(SignedBundleReport {
        product: manifest.product,
        version: manifest.version,
        key_id,
        target: manifest.target,
        manifest_file: "release.json".into(),
        signature_file: "release.sig".into(),
        checksums_file: "SHA256SUMS".into(),
        artifact_count: artifacts.len(),
        verified: true,
    })
}

pub fn sign_network_helper_release(
    helper_bin: &Path,
    output_dir: &Path,
    private_key_path: &Path,
    version: &semver::Version,
    helper_ipc_version: u16,
) -> Result<SignedBundleReport, ReleaseError> {
    if helper_ipc_version == 0 {
        return Err(ReleaseError::IncompatibleIpc);
    }
    let (pair, public_key) = load_private_key(private_key_path)?;
    let helper_bytes = read_verified_elf(helper_bin, NETWORK_HELPER_BINARY_NAME)?;
    ensure_output_dir(output_dir)?;

    let policy = NetworkHelperTrustPolicy {
        public_key,
        expected_version: version.clone(),
        expected_target: "linux-x86_64".into(),
        expected_helper_ipc_version: helper_ipc_version,
    };
    let key_id = policy.key_id();

    let artifact = ArtifactEntry {
        name: NETWORK_HELPER_BINARY_NAME.into(),
        size: helper_bytes.len() as u64,
        sha256: sha256_hex(&helper_bytes),
    };
    let manifest = NetworkHelperManifest {
        schema_version: 1,
        product: NETWORK_HELPER_PRODUCT.into(),
        version: version.to_string(),
        key_id: key_id.clone(),
        target: "linux-x86_64".into(),
        helper_ipc_version,
        artifact: artifact.clone(),
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|_| ReleaseError::InvalidManifest)?;
    let sig_hex = hex::encode(pair.sign(&manifest_bytes).as_ref());

    write_new_file(
        &output_dir.join(NETWORK_HELPER_BINARY_NAME),
        &helper_bytes,
        0o755,
    )?;
    write_new_file(
        &output_dir.join("network-helper.json"),
        &manifest_bytes,
        0o644,
    )?;
    write_new_file(
        &output_dir.join("network-helper.sig"),
        sig_hex.as_bytes(),
        0o644,
    )?;

    let mut sum_entries = vec![
        (sha256_hex(&manifest_bytes), "network-helper.json"),
        (sha256_hex(sig_hex.as_bytes()), "network-helper.sig"),
        (artifact.sha256, NETWORK_HELPER_BINARY_NAME),
    ];
    sum_entries.sort_by(|a, b| a.1.cmp(b.1));
    let mut sums = String::new();
    for (digest_hex, name) in sum_entries {
        sums.push_str(&format!("{digest_hex}  {name}\n"));
    }
    write_new_file(&output_dir.join("SHA256SUMS"), sums.as_bytes(), 0o644)?;

    verify_network_helper(output_dir, &policy)?;

    Ok(SignedBundleReport {
        product: manifest.product,
        version: manifest.version,
        key_id,
        target: manifest.target,
        manifest_file: "network-helper.json".into(),
        signature_file: "network-helper.sig".into(),
        checksums_file: "SHA256SUMS".into(),
        artifact_count: 1,
        verified: true,
    })
}

pub fn sign_engine_release(
    engine: EngineKind,
    engine_bin: &Path,
    output_dir: &Path,
    private_key_path: &Path,
    version: &semver::Version,
) -> Result<SignedBundleReport, ReleaseError> {
    let (pair, public_key) = load_private_key(private_key_path)?;
    let name = engine.name();
    let bytes = read_bounded(engine_bin, MAX_ENGINE_BYTES)?;
    if bytes.is_empty() {
        return Err(ReleaseError::ArtifactSize(name.to_string()));
    }
    if !is_linux_x86_64_executable(&bytes) {
        return Err(ReleaseError::ArtifactFormat(name.to_string()));
    }
    ensure_output_dir(output_dir)?;

    let trust = EngineTrust {
        engine,
        version: version.clone(),
        public_key,
    };
    let key_id = trust.key_id();
    let artifact = ArtifactEntry {
        name: name.into(),
        size: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
    };
    let manifest = EngineManifest {
        schema_version: 1,
        product: "RoxiProxy Engine".into(),
        engine,
        version: version.to_string(),
        target: "linux-x86_64".into(),
        key_id: key_id.clone(),
        artifact: artifact.clone(),
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|_| ReleaseError::InvalidManifest)?;
    let sig_hex = hex::encode(pair.sign(&manifest_bytes).as_ref());

    write_new_file(&output_dir.join(name), &bytes, 0o755)?;
    write_new_file(&output_dir.join("engine.json"), &manifest_bytes, 0o644)?;
    write_new_file(&output_dir.join("engine.sig"), sig_hex.as_bytes(), 0o644)?;

    let mut sum_entries = vec![
        (sha256_hex(&manifest_bytes), "engine.json"),
        (sha256_hex(sig_hex.as_bytes()), "engine.sig"),
        (artifact.sha256, name),
    ];
    sum_entries.sort_by(|a, b| a.1.cmp(b.1));
    let mut sums = String::new();
    for (digest_hex, entry_name) in sum_entries {
        sums.push_str(&format!("{digest_hex}  {entry_name}\n"));
    }
    write_new_file(&output_dir.join("SHA256SUMS"), sums.as_bytes(), 0o644)?;

    verify_engine(output_dir, &trust)?;

    Ok(SignedBundleReport {
        product: manifest.product,
        version: manifest.version,
        key_id,
        target: manifest.target,
        manifest_file: "engine.json".into(),
        signature_file: "engine.sig".into(),
        checksums_file: "SHA256SUMS".into(),
        artifact_count: 1,
        verified: true,
    })
}
