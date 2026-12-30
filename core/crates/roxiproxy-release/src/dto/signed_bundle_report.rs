use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBundleReport {
    pub product: String,
    pub version: String,
    pub key_id: String,
    pub target: String,
    pub manifest_file: String,
    pub signature_file: String,
    pub checksums_file: String,
    pub artifact_count: usize,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeygenReport {
    pub key_id: String,
    pub public_key_hex: String,
    pub private_key_path: String,
    pub public_key_path: String,
}
