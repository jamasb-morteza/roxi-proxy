use ring::{
    digest,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use roxiproxy_release::{
    actions::verify_release,
    dto::{ArtifactEntry, ReleaseManifest},
    errors::ReleaseError,
    models::TrustPolicy,
};
use std::{fs, path::Path};

struct Fixture {
    dir: tempfile::TempDir,
    key: Ed25519KeyPair,
    policy: TrustPolicy,
    manifest: ReleaseManifest,
}

fn elf() -> Vec<u8> {
    let mut b = vec![0; 128];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..18].copy_from_slice(&2u16.to_le_bytes());
    b[18..20].copy_from_slice(&62u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&0x400078u64.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    b[64..68].copy_from_slice(&1u32.to_le_bytes());
    b[68..72].copy_from_slice(&5u32.to_le_bytes());
    b[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
    b[96..104].copy_from_slice(&128u64.to_le_bytes());
    b[104..112].copy_from_slice(&128u64.to_le_bytes());
    b
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, bytes))
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let policy = TrustPolicy {
            public_key: key.public_key().as_ref().try_into().unwrap(),
            expected_version: "0.1.0".parse().unwrap(),
            expected_target: "linux-x86_64".into(),
            ipc_min: 1,
            ipc_max: 2,
        };
        let bytes = elf();
        let artifacts = ["roxiproxy", "roxiproxy-daemon"]
            .into_iter()
            .map(|name| {
                fs::write(dir.path().join(name), &bytes).unwrap();
                ArtifactEntry {
                    name: name.into(),
                    size: bytes.len() as u64,
                    sha256: hash(&bytes),
                }
            })
            .collect();
        let manifest = ReleaseManifest {
            schema_version: 1,
            product: "RoxiProxy".into(),
            version: "0.1.0".into(),
            key_id: policy.key_id(),
            target: "linux-x86_64".into(),
            ipc_min: 1,
            ipc_max: 2,
            artifacts,
        };
        let f = Self {
            dir,
            key,
            policy,
            manifest,
        };
        f.sign();
        f
    }
    fn path(&self) -> &Path {
        self.dir.path()
    }
    fn sign_bytes(&self, bytes: &[u8]) {
        fs::write(self.path().join("release.json"), bytes).unwrap();
        fs::write(
            self.path().join("release.sig"),
            hex::encode(self.key.sign(bytes)),
        )
        .unwrap();
    }
    fn sign(&self) {
        self.sign_bytes(&serde_json::to_vec(&self.manifest).unwrap());
    }
    fn error(&self) -> ReleaseError {
        verify_release(self.path(), &self.policy)
            .err()
            .expect("verification unexpectedly succeeded")
    }
    fn replace(&mut self, bytes: &[u8]) {
        fs::write(self.path().join("roxiproxy"), bytes).unwrap();
        self.manifest.artifacts[0].size = bytes.len() as u64;
        self.manifest.artifacts[0].sha256 = hash(bytes);
        self.sign();
    }
}

#[test]
fn signed_payload_returns_exact_verified_bytes() {
    let f = Fixture::new();
    let release = verify_release(f.path(), &f.policy).unwrap();
    fs::write(f.path().join("roxiproxy"), b"changed after verification").unwrap();
    assert_eq!(release.artifacts()[0].bytes(), elf());
    assert_eq!(release.report().version, "0.1.0");
    assert_eq!(release.artifacts().len(), 2);
}

#[test]
fn tampered_manifest_signature_is_rejected() {
    let f = Fixture::new();
    let mut bytes = fs::read(f.path().join("release.json")).unwrap();
    bytes.push(b' ');
    fs::write(f.path().join("release.json"), bytes).unwrap();
    assert!(matches!(f.error(), ReleaseError::BadSignature));
}

#[test]
fn wrong_trust_key_rejected() {
    let mut f = Fixture::new();
    f.policy.public_key = [0; 32];
    assert!(matches!(f.error(), ReleaseError::BadSignature));
}

#[test]
fn signed_wrong_key_id_rejected() {
    let mut f = Fixture::new();
    f.manifest.key_id = "other".into();
    f.sign();
    assert!(matches!(f.error(), ReleaseError::KeyMismatch));
}

#[test]
fn wrong_release_version_rejected() {
    let mut f = Fixture::new();
    f.manifest.version = "0.0.9".into();
    f.sign();
    assert!(matches!(f.error(), ReleaseError::VersionMismatch));
}

#[test]
fn wrong_target_rejected() {
    let mut f = Fixture::new();
    f.manifest.target = "linux-aarch64".into();
    f.sign();
    assert!(matches!(f.error(), ReleaseError::TargetMismatch));
}

#[test]
fn incompatible_ipc_rejected() {
    let mut f = Fixture::new();
    f.manifest.ipc_min = 3;
    f.manifest.ipc_max = 4;
    f.sign();
    assert!(matches!(f.error(), ReleaseError::IncompatibleIpc));
}

#[test]
fn duplicate_and_traversal_names_rejected() {
    let mut f = Fixture::new();
    for name in ["roxiproxy", "../roxiproxy-daemon", "/tmp/file"] {
        f.manifest.artifacts[1].name = name.into();
        f.sign();
        assert!(matches!(f.error(), ReleaseError::InvalidArtifact));
    }
}

#[test]
fn altered_payload_rejected() {
    let f = Fixture::new();
    let mut bytes = elf();
    bytes[127] ^= 1;
    fs::write(f.path().join("roxiproxy"), bytes).unwrap();
    assert!(matches!(f.error(), ReleaseError::ArtifactHash(_)));
}

#[test]
fn truncated_and_oversized_payload_rejected() {
    let f = Fixture::new();
    fs::write(f.path().join("roxiproxy"), b"small").unwrap();
    assert!(matches!(f.error(), ReleaseError::ArtifactSize(_)));
    fs::write(f.path().join("roxiproxy"), vec![0; 129]).unwrap();
    assert!(matches!(f.error(), ReleaseError::SizeLimit));
}

#[test]
fn signed_wrong_architecture_rejected() {
    let mut f = Fixture::new();
    let mut bytes = elf();
    bytes[18..20].copy_from_slice(&183u16.to_le_bytes());
    f.replace(&bytes);
    assert!(matches!(f.error(), ReleaseError::ArtifactFormat(_)));
}

#[test]
fn signed_invalid_elf_rejected() {
    let mut f = Fixture::new();
    f.replace(b"#!/bin/sh");
    assert!(matches!(f.error(), ReleaseError::ArtifactFormat(_)));
    let mut bytes = elf();
    bytes[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    f.replace(&bytes);
    assert!(matches!(f.error(), ReleaseError::ArtifactFormat(_)));
}

#[test]
fn schema_product_and_unknown_field_rejected() {
    let mut f = Fixture::new();
    f.manifest.schema_version = 2;
    f.sign();
    assert!(matches!(f.error(), ReleaseError::UnsupportedManifest));
    f.manifest.schema_version = 1;
    f.manifest.product = "other".into();
    f.sign();
    assert!(matches!(f.error(), ReleaseError::UnsupportedManifest));
    f.manifest.product = "RoxiProxy".into();
    let mut value = serde_json::to_value(&f.manifest).unwrap();
    value["extra"] = true.into();
    f.sign_bytes(&serde_json::to_vec(&value).unwrap());
    assert!(matches!(f.error(), ReleaseError::InvalidManifest));
}

#[test]
fn bad_signature_encoding_and_oversized_manifest_rejected() {
    let f = Fixture::new();
    fs::write(f.path().join("release.sig"), "bad").unwrap();
    assert!(matches!(f.error(), ReleaseError::InvalidEncoding));
    fs::write(f.path().join("release.json"), vec![0; 65537]).unwrap();
    assert!(matches!(f.error(), ReleaseError::SizeLimit));
}

#[cfg(unix)]
#[test]
fn symlink_payload_rejected() {
    let f = Fixture::new();
    let path = f.path().join("roxiproxy");
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(f.path().join("roxiproxy-daemon"), path).unwrap();
    assert!(matches!(f.error(), ReleaseError::Input(_)));
}

mod network_helper_package {
    use super::*;
    use roxiproxy_release::{
        actions::{NETWORK_HELPER_BINARY_NAME, NETWORK_HELPER_PRODUCT, verify_network_helper},
        dto::NetworkHelperManifest,
        models::NetworkHelperTrustPolicy,
    };

    struct HelperFixture {
        dir: tempfile::TempDir,
        key: Ed25519KeyPair,
        policy: NetworkHelperTrustPolicy,
        manifest: NetworkHelperManifest,
    }

    impl HelperFixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
            let policy = NetworkHelperTrustPolicy {
                public_key: key.public_key().as_ref().try_into().unwrap(),
                expected_version: "0.1.0".parse().unwrap(),
                expected_target: "linux-x86_64".into(),
                expected_helper_ipc_version: 1,
            };
            let bytes = elf();
            fs::write(dir.path().join(NETWORK_HELPER_BINARY_NAME), &bytes).unwrap();
            let manifest = NetworkHelperManifest {
                schema_version: 1,
                product: NETWORK_HELPER_PRODUCT.into(),
                version: "0.1.0".into(),
                key_id: policy.key_id(),
                target: "linux-x86_64".into(),
                helper_ipc_version: 1,
                artifact: ArtifactEntry {
                    name: NETWORK_HELPER_BINARY_NAME.into(),
                    size: bytes.len() as u64,
                    sha256: hash(&bytes),
                },
            };
            let fixture = Self {
                dir,
                key,
                policy,
                manifest,
            };
            fixture.sign();
            fixture
        }

        fn path(&self) -> &Path {
            self.dir.path()
        }

        fn sign_bytes(&self, bytes: &[u8]) {
            fs::write(self.path().join("network-helper.json"), bytes).unwrap();
            fs::write(
                self.path().join("network-helper.sig"),
                hex::encode(self.key.sign(bytes)),
            )
            .unwrap();
        }

        fn sign(&self) {
            self.sign_bytes(&serde_json::to_vec(&self.manifest).unwrap());
        }

        fn err(&self) -> ReleaseError {
            verify_network_helper(self.path(), &self.policy)
                .expect_err("network helper verification unexpectedly succeeded")
        }
    }

    #[test]
    fn network_helper_signed_package_verifies_and_rejects_cross_product_and_tampering() {
        let f = HelperFixture::new();
        let verified = verify_network_helper(f.path(), &f.policy).unwrap();
        assert_eq!(verified.binary, elf());
        assert_eq!(verified.helper_ipc_version, 1);
        assert_eq!(verified.sha256, hash(&elf()));

        // Cross-product manifests (Core or Engine) must be refused.
        let mut wrong_product = f.manifest.clone();
        wrong_product.product = "RoxiProxy".into();
        f.sign_bytes(&serde_json::to_vec(&wrong_product).unwrap());
        assert!(matches!(f.err(), ReleaseError::UnsupportedManifest));

        let mut engine_product = f.manifest.clone();
        engine_product.product = "RoxiProxy Engine".into();
        f.sign_bytes(&serde_json::to_vec(&engine_product).unwrap());
        assert!(matches!(f.err(), ReleaseError::UnsupportedManifest));

        // Wrong IPC version, wrong key, wrong version, bad signature.
        let mut wrong_ipc = f.manifest.clone();
        wrong_ipc.helper_ipc_version = 2;
        f.sign_bytes(&serde_json::to_vec(&wrong_ipc).unwrap());
        assert!(matches!(f.err(), ReleaseError::IncompatibleIpc));

        let mut wrong_ver = f.manifest.clone();
        wrong_ver.version = "0.1.1".into();
        f.sign_bytes(&serde_json::to_vec(&wrong_ver).unwrap());
        assert!(matches!(f.err(), ReleaseError::VersionMismatch));

        f.sign();
        let mut bad_key = f.policy.clone();
        bad_key.public_key[0] ^= 1;
        assert!(matches!(
            verify_network_helper(f.path(), &bad_key),
            Err(ReleaseError::BadSignature)
        ));

        fs::write(f.path().join("network-helper.sig"), "bad").unwrap();
        assert!(matches!(f.err(), ReleaseError::InvalidEncoding));

        // Altered ELF bytes, non-ELF script, and symlinked binary must fail.
        f.sign();
        let mut altered = elf();
        altered[127] ^= 1;
        fs::write(f.path().join(NETWORK_HELPER_BINARY_NAME), &altered).unwrap();
        assert!(matches!(f.err(), ReleaseError::ArtifactHash(_)));

        let script = b"#!/bin/sh\necho hi\n";
        let mut script_manifest = f.manifest.clone();
        script_manifest.artifact.size = script.len() as u64;
        script_manifest.artifact.sha256 = hash(script);
        fs::write(f.path().join(NETWORK_HELPER_BINARY_NAME), script).unwrap();
        f.sign_bytes(&serde_json::to_vec(&script_manifest).unwrap());
        assert!(matches!(f.err(), ReleaseError::ArtifactFormat(_)));

        #[cfg(unix)]
        {
            f.sign();
            let bin = f.path().join(NETWORK_HELPER_BINARY_NAME);
            let target = f.path().join("other");
            fs::write(&target, elf()).unwrap();
            fs::remove_file(&bin).unwrap();
            std::os::unix::fs::symlink(target, bin).unwrap();
            assert!(matches!(f.err(), ReleaseError::Input(_)));
        }
    }
}
