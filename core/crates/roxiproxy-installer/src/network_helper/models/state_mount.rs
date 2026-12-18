use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Kernel-observed state-mount status from `statx` and `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateMountInspection {
    pub mount_id: u64,
    pub unique_mount_id: Option<u64>,
    pub mount_point: PathBuf,
    pub fs_type: String,
    pub is_dedicated_mount: bool,
    pub is_non_propagating: bool,
    pub is_hardened: bool,
    pub has_unique_mount_id: bool,
    pub propagation_tags: Vec<String>,
    pub mount_options: Vec<String>,
}

impl StateMountInspection {
    /// True only when the target path is its own non-propagating hardened mount
    /// with Linux `STATX_MNT_ID_UNIQUE` support.
    pub fn is_valid_private_state_mount(&self) -> bool {
        self.is_dedicated_mount
            && self.is_non_propagating
            && self.is_hardened
            && self.has_unique_mount_id
    }
}
