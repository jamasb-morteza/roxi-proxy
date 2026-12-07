use crate::providers::errors::ProviderError;
use zeroize::Zeroizing;
/// Opaque secret bytes. Not serializable, never prints content via Debug.
pub struct Credential(Zeroizing<Vec<u8>>);
impl Credential {
    pub const MAX_BYTES: usize = 16 * 1024;
    pub fn new(bytes: Vec<u8>) -> Result<Self, ProviderError> {
        let bytes = Zeroizing::new(bytes);
        if bytes.is_empty() || bytes.len() > Self::MAX_BYTES {
            return Err(ProviderError::InvalidField("credential"));
        }
        Ok(Self(bytes))
    }
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credential([REDACTED])")
    }
}
