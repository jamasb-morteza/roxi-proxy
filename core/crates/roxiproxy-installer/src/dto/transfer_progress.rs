use roxiproxy_release::{MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseFile {
    #[serde(rename = "release.json")]
    Manifest,
    #[serde(rename = "release.sig")]
    Signature,
    #[serde(rename = "roxiproxy")]
    Cli,
    #[serde(rename = "roxiproxy-daemon")]
    Daemon,
}
impl ReleaseFile {
    pub const ALL: [Self; 4] = [Self::Manifest, Self::Signature, Self::Cli, Self::Daemon];
    pub fn name(self) -> &'static str {
        match self {
            Self::Manifest => "release.json",
            Self::Signature => "release.sig",
            Self::Cli => "roxiproxy",
            Self::Daemon => "roxiproxy-daemon",
        }
    }
    pub fn limit(self) -> u64 {
        match self {
            Self::Manifest => MAX_MANIFEST_BYTES,
            Self::Signature => 128,
            _ => MAX_ARTIFACT_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferProgress {
    pub file: ReleaseFile,
    pub received: u64,
    pub total: Option<u64>,
    pub bytes_per_second: Option<u64>,
    pub eta_seconds: Option<u64>,
    pub complete: bool,
}
impl TransferProgress {
    pub fn valid(&self) -> bool {
        self.received <= self.file.limit()
            && self.total.is_none_or(|n| {
                n > 0
                    && n <= self.file.limit()
                    && self.received <= n
                    && (!self.complete || self.received == n)
            })
            && (!self.complete || self.received > 0)
            && self
                .bytes_per_second
                .is_none_or(|n| n > 0 && n <= 1_000_000_000)
            && self.eta_seconds.is_none_or(|eta| {
                self.total
                    .zip(self.bytes_per_second)
                    .is_some_and(|(total, rate)| {
                        rate > 0 && eta == total.saturating_sub(self.received).div_ceil(rate)
                    })
            })
    }
}
