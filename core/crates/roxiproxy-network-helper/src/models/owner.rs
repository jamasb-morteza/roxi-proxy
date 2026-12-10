/// Kernel-attested connection owner. Not an authorization for host routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub uid: u32,
    pub pid: u32,
}
impl Owner {
    pub fn authenticate(uid: u32, pid: Option<u32>, allowed_uid: u32) -> Option<Self> {
        if uid != allowed_uid || uid == 0 {
            return None;
        }
        let pid = pid.filter(|pid| *pid > 0)?;
        Some(Self { uid, pid })
    }
}
