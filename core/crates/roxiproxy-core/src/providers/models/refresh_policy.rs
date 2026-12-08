use crate::providers::errors::ProviderError;

#[derive(Debug, Clone, Copy)]
pub struct RefreshPolicy {
    interval_ms: u64,
    retry_base_ms: u64,
    retry_limit: u8,
}
impl RefreshPolicy {
    /// A bounded policy for scheduling a new review, not permission to apply.
    pub fn new(
        interval_seconds: u64,
        retry_base_seconds: u64,
        retry_limit: u8,
    ) -> Result<Self, ProviderError> {
        if !(60..=604800).contains(&interval_seconds)
            || !(5..=3600).contains(&retry_base_seconds)
            || retry_base_seconds > interval_seconds
            || retry_limit > 5
        {
            return Err(ProviderError::InvalidField("refresh_policy"));
        }
        Ok(Self {
            interval_ms: interval_seconds * 1000,
            retry_base_ms: retry_base_seconds * 1000,
            retry_limit,
        })
    }
    pub fn interval_ms(self) -> u64 {
        self.interval_ms
    }
    pub fn retry_limit(self) -> u8 {
        self.retry_limit
    }
    pub fn retry_delay_ms(self, failures: u8) -> u64 {
        self.retry_base_ms
            .saturating_mul(1u64 << failures.saturating_sub(1).min(5))
            .min(self.interval_ms)
    }
}
