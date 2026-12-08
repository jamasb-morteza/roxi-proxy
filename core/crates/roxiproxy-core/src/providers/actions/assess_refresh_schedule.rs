use crate::providers::{
    dto::{RefreshSchedule, RefreshScheduleState, SubscriptionHistory},
    errors::ProviderError,
    models::{RefreshPolicy, SubscriptionId},
    repositories::SqliteProfiles,
};
use RefreshScheduleState::*;
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

/// Pure policy decision using persisted completed attempts. Only a
/// repository-busy error is considered retryable by this local policy.
pub fn assess_refresh_history(
    history: &SubscriptionHistory,
    policy: RefreshPolicy,
    now: u64,
) -> Result<RefreshSchedule, ProviderError> {
    let mut out = RefreshSchedule {
        subscription_id: history.subscription_id.clone(),
        state: Due,
        assessed_at_ms: now,
        next_review_at_ms: Some(now),
        consecutive_failures: 0,
        latest_error_code: None,
        automatic_apply_authorized: false,
        background_worker_active: false,
    };
    let Some(last) = history.attempts.first() else {
        return Ok(out);
    };
    let completed = u64::try_from(last.completed_at_ms).map_err(|_| ProviderError::Storage)?;
    out.latest_error_code = last.error_code.clone();
    if completed > now {
        out.state = ClockUncertain;
        out.next_review_at_ms = None;
        return Ok(out);
    }
    if last.error_code.is_none() {
        let next = completed
            .checked_add(policy.interval_ms())
            .ok_or(ProviderError::Storage)?;
        out.state = if now >= next { Due } else { Waiting };
        out.next_review_at_ms = Some(next);
        return Ok(out);
    }
    // A non-transient failure anywhere in the current failure streak
    // requires review; later transient errors must not erase that gate.
    let streak: Vec<_> = history
        .attempts
        .iter()
        .take_while(|r| r.error_code.is_some())
        .collect();
    out.consecutive_failures = u8::try_from(streak.len()).unwrap_or(u8::MAX);
    if streak
        .iter()
        .any(|r| r.error_code.as_deref() != Some("PROVIDER_STORAGE_BUSY"))
    {
        out.state = ReviewRequired;
        out.next_review_at_ms = None;
        return Ok(out);
    }
    if out.consecutive_failures > policy.retry_limit() {
        out.state = RetryExhausted;
        out.next_review_at_ms = None;
        return Ok(out);
    }
    let next = completed
        .checked_add(policy.retry_delay_ms(out.consecutive_failures))
        .ok_or(ProviderError::Storage)?;
    out.state = if now >= next { RetryDue } else { RetryWaiting };
    out.next_review_at_ms = Some(next);
    Ok(out)
}

pub fn assess_refresh_schedule(
    data: &Path,
    id: &SubscriptionId,
    policy: RefreshPolicy,
) -> Result<RefreshSchedule, ProviderError> {
    let history = SqliteProfiles::open_existing(data)?.subscription_history(id, 50, None)?;
    let now = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ProviderError::Storage)?
            .as_millis(),
    )
    .map_err(|_| ProviderError::Storage)?;
    assess_refresh_history(&history, policy, now)
}
