#![cfg(target_os = "linux")]
use roxiproxy_core::providers::{
    actions::assess_refresh_history,
    dto::{RefreshAttempt, RefreshScheduleState as State, SubscriptionHistory},
    models::RefreshPolicy,
};
fn attempt(sequence: i64, time: i64, error: Option<&str>) -> RefreshAttempt {
    RefreshAttempt {
        sequence,
        requested_revision: 1,
        committed_revision: error.is_none().then_some(1),
        completed_at_ms: time,
        duration_ms: 2,
        added: 0,
        updated: 0,
        unchanged: 0,
        detached: 0,
        error_code: error.map(str::to_owned),
    }
}
fn history(attempts: Vec<RefreshAttempt>) -> SubscriptionHistory {
    SubscriptionHistory {
        subscription_id: "1".repeat(32),
        attempts,
        next_before: None,
        last_success_at_ms: None,
        last_failure_at_ms: None,
    }
}
#[test]
fn interval_and_clock_gate() {
    let policy = RefreshPolicy::new(60, 5, 3).unwrap();
    let empty = assess_refresh_history(&history(vec![]), policy, 1000).unwrap();
    assert_eq!(empty.state, State::Due);
    assert!(!empty.automatic_apply_authorized && !empty.background_worker_active);
    let h = history(vec![attempt(1, 1000, None)]);
    let waiting = assess_refresh_history(&h, policy, 60999).unwrap();
    assert_eq!(waiting.state, State::Waiting);
    assert_eq!(waiting.next_review_at_ms, Some(61000));
    assert_eq!(
        assess_refresh_history(&h, policy, 61000).unwrap().state,
        State::Due
    );
    let clock = assess_refresh_history(&h, policy, 999).unwrap();
    assert_eq!(clock.state, State::ClockUncertain);
    assert_eq!(clock.next_review_at_ms, None);
}
#[test]
fn retry_backoff_is_bounded_and_exhaustion_is_explicit() {
    let policy = RefreshPolicy::new(60, 5, 3).unwrap();
    let busy = Some("PROVIDER_STORAGE_BUSY");
    for count in 1..=4 {
        let h = history(
            (1..=count)
                .rev()
                .map(|n| attempt(n, 1000 * n, busy))
                .collect(),
        );
        let next = 1000 * count as u64 + 5000 * (1u64 << (count - 1));
        let waiting = assess_refresh_history(&h, policy, next - 1).unwrap();
        assert_eq!(waiting.consecutive_failures, count as u8);
        if count <= 3 {
            assert_eq!(waiting.state, State::RetryWaiting);
            assert_eq!(waiting.next_review_at_ms, Some(next));
            assert_eq!(
                assess_refresh_history(&h, policy, next).unwrap().state,
                State::RetryDue
            );
        } else {
            assert_eq!(waiting.state, State::RetryExhausted);
            assert_eq!(waiting.next_review_at_ms, None);
        }
    }
    assert_eq!(
        RefreshPolicy::new(60, 60, 5).unwrap().retry_delay_ms(5),
        60000
    );
}
#[test]
fn permanent_errors_require_review_until_success() {
    let p = RefreshPolicy::new(60, 5, 3).unwrap();
    let h = history(vec![
        attempt(2, 2000, Some("PROVIDER_STORAGE_BUSY")),
        attempt(1, 1000, Some("PROFILE_CONFLICT")),
    ]);
    let r = assess_refresh_history(&h, p, 100000).unwrap();
    assert_eq!(r.state, State::ReviewRequired);
    assert_eq!(r.next_review_at_ms, None);
    let h = history(vec![
        attempt(3, 3000, None),
        attempt(2, 2000, Some("INVALID_PROFILE")),
    ]);
    assert_eq!(
        assess_refresh_history(&h, p, 100000).unwrap().state,
        State::Due
    );
    let h = history(vec![attempt(1, 1000, Some("PROVIDER_STORAGE_BUSY"))]);
    assert_eq!(
        assess_refresh_history(&h, RefreshPolicy::new(60, 5, 0).unwrap(), 100000)
            .unwrap()
            .state,
        State::RetryExhausted
    );
}
#[test]
fn invalid_policy_bounds_are_rejected() {
    for (interval, base, retries) in [
        (59, 5, 3),
        (604801, 5, 3),
        (60, 4, 3),
        (60, 61, 3),
        (7200, 3601, 3),
        (60, 5, 6),
    ] {
        assert!(RefreshPolicy::new(interval, base, retries).is_err());
    }
}
