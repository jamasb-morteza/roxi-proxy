use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReleaseError {
    #[error("release input is missing, unsafe or unreadable")]
    Input(#[from] std::io::Error),
    #[error("release input exceeds allowed size")]
    SizeLimit,
    #[error("invalid trust key or signature encoding")]
    InvalidEncoding,
    #[error("release signature verification failed")]
    BadSignature,
    #[error("invalid manifest JSON")]
    InvalidManifest,
    #[error("manifest schema or product is unsupported")]
    UnsupportedManifest,
    #[error("release version does not match the explicitly requested version")]
    VersionMismatch,
    #[error("release signing key identity does not match policy")]
    KeyMismatch,
    #[error("release target is unsupported or does not match policy")]
    TargetMismatch,
    #[error("release IPC range is incompatible")]
    IncompatibleIpc,
    #[error("invalid or duplicate artifact metadata")]
    InvalidArtifact,
    #[error("artifact size mismatch: {0}")]
    ArtifactSize(String),
    #[error("artifact digest mismatch: {0}")]
    ArtifactHash(String),
    #[error("artifact is not a compatible Linux ELF executable: {0}")]
    ArtifactFormat(String),
    #[error("private key file must be owner-only (0600)")]
    UnsafeKeyPermissions,
}

impl ReleaseError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Input(_) => "INPUT_ERROR",
            Self::SizeLimit => "SIZE_LIMIT",
            Self::InvalidEncoding => "INVALID_ENCODING",
            Self::BadSignature => "BAD_SIGNATURE",
            Self::InvalidManifest => "INVALID_MANIFEST",
            Self::UnsupportedManifest => "UNSUPPORTED_MANIFEST",
            Self::VersionMismatch => "VERSION_MISMATCH",
            Self::KeyMismatch => "KEY_MISMATCH",
            Self::TargetMismatch => "TARGET_MISMATCH",
            Self::IncompatibleIpc => "INCOMPATIBLE_IPC",
            Self::InvalidArtifact => "INVALID_ARTIFACT",
            Self::ArtifactSize(_) => "ARTIFACT_SIZE",
            Self::ArtifactHash(_) => "ARTIFACT_HASH",
            Self::ArtifactFormat(_) => "ARTIFACT_FORMAT",
            Self::UnsafeKeyPermissions => "UNSAFE_KEY_PERMISSIONS",
        }
    }
}
