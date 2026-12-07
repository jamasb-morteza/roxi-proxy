#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ring::{
    digest,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use roxiproxy_installer::{
    adapters::InstallLock,
    engines::actions::{inspect_engine, install_engine, plan_engine},
    errors::InstallError,
};
use roxiproxy_release::{
    actions::{MAX_ENGINE_BYTES, verify_engine},
    dto::{ArtifactEntry, EngineManifest},
    models::{EngineKind, EngineTrust},
};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
};

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    bundle: PathBuf,
    key: Ed25519KeyPair,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("providers");
        let bundle = temp.path().join("bundle");
        fs::create_dir(&bundle).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        Self {
            _temp: temp,
            root,
            bundle,
            key,
        }
    }
    fn trust(&self, engine: EngineKind, version: &str) -> EngineTrust {
        EngineTrust {
            engine,
            version: version.parse().unwrap(),
            public_key: self.key.public_key().as_ref().try_into().unwrap(),
        }
    }
    fn payload(&self, trust: &EngineTrust) {
        let bytes = fs::read("/usr/bin/true").unwrap();
        fs::write(self.bundle.join(trust.engine.name()), &bytes).unwrap();
        self.sign(trust, &bytes, bytes.len() as u64);
    }
    fn sign(&self, trust: &EngineTrust, bytes: &[u8], size: u64) {
        let manifest = EngineManifest {
            schema_version: 1,
            product: "RoxiProxy Engine".into(),
            engine: trust.engine,
            version: trust.version.to_string(),
            target: "linux-x86_64".into(),
            key_id: trust.key_id(),
            artifact: ArtifactEntry {
                name: trust.engine.name().into(),
                size,
                sha256: hex::encode(digest::digest(&digest::SHA256, bytes)),
            },
        };
        let raw = serde_json::to_vec(&manifest).unwrap();
        fs::write(self.bundle.join("engine.json"), &raw).unwrap();
        fs::write(
            self.bundle.join("engine.sig"),
            hex::encode(self.key.sign(&raw).as_ref()),
        )
        .unwrap();
    }
    fn install(
        &self,
        trust: &EngineTrust,
    ) -> Result<roxiproxy_installer::engines::dto::EngineReport, InstallError> {
        install_engine(&self.root, &self.bundle, trust, true, |_| {})
    }
    fn version(&self, trust: &EngineTrust) -> PathBuf {
        self.root
            .join(trust.engine.name())
            .join("versions")
            .join(trust.version.to_string())
    }
}
#[test]
fn consent_and_read_only_plan_do_not_create_storage() {
    let f = Fixture::new();
    let trust = f.trust(EngineKind::SingBox, "1.2.3");
    f.payload(&trust);
    assert_eq!(
        inspect_engine(&f.root, &trust).unwrap().state,
        "not_installed"
    );
    let plan = plan_engine(&f.root, &f.bundle, &trust).unwrap();
    assert_eq!(plan.state, "available_verified");
    assert!(plan.verified_size.unwrap() > 0);
    assert!(!plan.runnable && !plan.process_started);
    assert!(matches!(
        install_engine(&f.root, &f.bundle, &trust, false, |_| panic!(
            "consent bypass"
        )),
        Err(InstallError::ConsentRequired)
    ));
    assert!(!f.root.exists());
}
#[test]
fn versioned_install_is_verified_idempotent_and_does_not_activate() {
    let f = Fixture::new();
    let trust = f.trust(EngineKind::SingBox, "1.2.3");
    f.payload(&trust);
    let mut phases = vec![];
    let result = install_engine(&f.root, &f.bundle, &trust, true, |s| phases.push(s)).unwrap();
    assert_eq!(phases, ["verifying", "installing", "installed"]);
    assert_eq!(result.state, "installed_verified");
    assert!(!result.runnable && !result.process_started);
    let dir = f.version(&trust);
    assert_eq!(
        fs::read(dir.join("sing-box")).unwrap(),
        fs::read("/usr/bin/true").unwrap()
    );
    assert_eq!(
        fs::metadata(dir.join("sing-box"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o700
    );
    assert_eq!(
        fs::metadata(dir.join("engine.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
    assert_eq!(
        inspect_engine(&f.root, &trust).unwrap().state,
        "installed_verified"
    );
    assert_eq!(f.install(&trust).unwrap().state, "already_installed");
    assert_eq!(
        plan_engine(&f.root, &f.bundle, &trust).unwrap().state,
        "already_installed"
    );
    assert!(!f.root.join("sing-box/current").exists());
    assert!(!f.root.join("sing-box/bin").exists());
    let other = f.trust(EngineKind::SingBox, "1.2.4");
    f.payload(&other);
    assert_eq!(f.install(&other).unwrap().state, "installed_verified");
    assert!(dir.exists() && f.version(&other).exists());
    let xray = f.trust(EngineKind::Xray, "2.0.0");
    f.payload(&xray);
    assert_eq!(f.install(&xray).unwrap().state, "installed_verified");
    assert!(f.version(&xray).exists());
}
#[test]
fn trust_mismatch_tamper_and_invalid_format_fail_before_writes() {
    let f = Fixture::new();
    let trust = f.trust(EngineKind::SingBox, "1.2.3");
    f.payload(&trust);
    let wrong_version = f.trust(EngineKind::SingBox, "1.2.4");
    let wrong_engine = f.trust(EngineKind::Xray, "1.2.3");
    let wrong_key = EngineTrust {
        engine: trust.engine,
        version: trust.version.clone(),
        public_key: [0u8; 32],
    };
    for p in [&wrong_version, &wrong_engine, &wrong_key] {
        assert!(f.install(p).is_err());
        assert!(!f.root.exists());
    }
    fs::write(f.bundle.join("sing-box"), "tampered").unwrap();
    assert!(f.install(&trust).is_err());
    assert!(!f.root.exists());
    let bytes = b"#!/bin/sh\nexit 0\n";
    fs::write(f.bundle.join("sing-box"), bytes).unwrap();
    f.sign(&trust, bytes, bytes.len() as u64);
    assert!(f.install(&trust).is_err());
    assert!(!f.root.exists());
    f.sign(&trust, bytes, MAX_ENGINE_BYTES + 1);
    assert!(f.install(&trust).is_err());
    assert!(!f.root.exists());
}
#[test]
fn corrupt_existing_release_is_not_replaced() {
    let f = Fixture::new();
    let trust = f.trust(EngineKind::Xray, "1.0.0");
    f.payload(&trust);
    f.install(&trust).unwrap();
    let binary = f.version(&trust).join("xray");
    fs::write(&binary, "corruption").unwrap();
    assert!(inspect_engine(&f.root, &trust).is_err());
    assert!(plan_engine(&f.root, &f.bundle, &trust).is_err());
    assert!(f.install(&trust).is_err());
    assert_eq!(fs::read(&binary).unwrap(), b"corruption");
}
#[test]
fn unsafe_paths_and_extra_files_are_preserved() {
    let f = Fixture::new();
    let trust = f.trust(EngineKind::Xray, "1.0.0");
    f.payload(&trust);
    let foreign = f._temp.path().join("foreign");
    fs::create_dir(&foreign).unwrap();
    symlink(&foreign, &f.root).unwrap();
    assert!(f.install(&trust).is_err());
    assert!(inspect_engine(&f.root, &trust).is_err());
    assert_eq!(fs::read_dir(&foreign).unwrap().count(), 0);
    fs::remove_file(&f.root).unwrap();
    f.install(&trust).unwrap();
    let unexpected = f.version(&trust).join("user-data");
    fs::write(&unexpected, "preserve").unwrap();
    assert!(inspect_engine(&f.root, &trust).is_err());
    assert!(f.install(&trust).is_err());
    assert_eq!(fs::read_to_string(unexpected).unwrap(), "preserve");
}
#[test]
fn same_engine_lock_blocks_publication_without_touching_other_engine() {
    let f = Fixture::new();
    let trust = f.trust(EngineKind::Xray, "1.0.0");
    f.payload(&trust);
    let engine = f.root.join("xray");
    fs::create_dir_all(&engine).unwrap();
    for dir in [&f.root, &engine] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let _guard = InstallLock::acquire(&engine.join("install.lock")).unwrap();
    assert!(matches!(f.install(&trust), Err(InstallError::Busy)));
    assert!(!f.version(&trust).exists());
    let sing = f.trust(EngineKind::SingBox, "1.0.0");
    f.payload(&sing);
    assert_eq!(f.install(&sing).unwrap().state, "installed_verified");
}
#[test]
fn verified_bytes_are_not_reopened_from_mutated_bundle() {
    let f = Fixture::new();
    let trust = f.trust(EngineKind::Xray, "1.0.0");
    f.payload(&trust);
    let release = verify_engine(&f.bundle, &trust).unwrap();
    fs::write(f.bundle.join("xray"), "changed").unwrap();
    assert_eq!(
        release.files()[0].1,
        fs::read(Path::new("/usr/bin/true")).unwrap()
    );
    assert!(f.install(&trust).is_err());
}

#[test]
fn shared_verified_leases_fence_mutation_until_last_release() {
    use roxiproxy_installer::engines::actions::lease_engine;
    let f = Fixture::new();
    let trust = f.trust(EngineKind::Xray, "1.0.0");
    f.payload(&trust);
    assert!(lease_engine(&f.root, &trust).is_err());
    assert!(!f.root.exists());
    f.install(&trust).unwrap();
    let a = lease_engine(&f.root, &trust).unwrap();
    let b = lease_engine(&f.root, &trust).unwrap();
    assert_eq!(a.binary(), f.version(&trust).join("xray"));
    assert_eq!(a.version(), "1.0.0");
    assert!(matches!(f.install(&trust), Err(InstallError::Busy)));
    drop(a);
    assert!(matches!(f.install(&trust), Err(InstallError::Busy)));
    drop(b);
    assert_eq!(f.install(&trust).unwrap().state, "already_installed");
    fs::write(f.version(&trust).join("xray"), "tampered").unwrap();
    assert!(lease_engine(&f.root, &trust).is_err());
}
