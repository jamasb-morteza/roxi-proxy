use semver::Version;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineKind {
    SingBox,
    Xray,
}
impl EngineKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::SingBox => "sing-box",
            Self::Xray => "xray",
        }
    }
}
/// Independent trust anchor, exact expected engine/version, never sourced from a bundle.
pub struct EngineTrust {
    pub engine: EngineKind,
    pub version: Version,
    pub public_key: [u8; 32],
}
impl EngineTrust {
    pub fn key_id(&self) -> String {
        hex::encode(ring::digest::digest(
            &ring::digest::SHA256,
            &self.public_key,
        ))
    }
}
/// Only the verifier can construct a verified engine release.
pub struct VerifiedEngine {
    pub(crate) engine: EngineKind,
    pub(crate) version: Version,
    pub(crate) binary: Vec<u8>,
    pub(crate) manifest: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}
impl VerifiedEngine {
    pub fn engine(&self) -> EngineKind {
        self.engine
    }
    pub fn version(&self) -> &Version {
        &self.version
    }
    pub fn files(&self) -> [(&'static str, &[u8], u32); 3] {
        [
            (self.engine.name(), &self.binary, 0o700),
            ("engine.json", &self.manifest, 0o600),
            ("engine.sig", &self.signature, 0o600),
        ]
    }
    pub fn size(&self) -> u64 {
        self.binary.len() as u64
    }
}
