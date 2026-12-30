use crate::providers::{
    dto::{LatencyMetrics, ProbeAttempt, ProbeMetrics},
    errors::ProviderError,
};

/// Scope and order are supplied by the repository's consistent bounded
/// snapshot. Latency uses successful HTTPS observations only.
pub(crate) fn summarize_probe_history(
    rows: &[ProbeAttempt],
) -> Result<ProbeMetrics, ProviderError> {
    if rows.len() > 64 {
        return Err(ProviderError::Storage);
    }
    let mut successes = 0;
    let mut latency = Vec::new();
    for row in rows {
        if row.error_code.is_none() {
            if !row.status.is_some_and(|s| (200..300).contains(&s)) {
                return Err(ProviderError::Storage);
            }
            latency.push(
                row.latency_ms
                    .filter(|n| *n >= 0)
                    .ok_or(ProviderError::Storage)?,
            );
            successes += 1;
        }
    }
    let consecutive_failures = rows.iter().take_while(|r| r.error_code.is_some()).count();
    latency.sort_unstable();
    let n = latency.len();
    let percentile = |p: usize| {
        if n == 0 {
            None
        } else {
            Some(latency[(n * p).div_ceil(100) - 1])
        }
    };
    Ok(ProbeMetrics {
        samples: rows.len(),
        successes,
        failures: rows.len() - successes,
        success_rate_percent: if rows.is_empty() {
            None
        } else {
            Some(100.0 * successes as f64 / rows.len() as f64)
        },
        consecutive_failures,
        failure_streak_may_be_longer: consecutive_failures > 0
            && consecutive_failures == rows.len(),
        latency: LatencyMetrics {
            samples: n,
            min_ms: latency.first().copied(),
            max_ms: latency.last().copied(),
            avg_ms: (n > 0).then(|| latency.iter().map(|&x| x as f64).sum::<f64>() / n as f64),
            p50_ms: percentile(50),
            p95_ms: percentile(95),
        },
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn row(
        sequence: i64,
        status: Option<u16>,
        latency: Option<i64>,
        error: Option<&str>,
    ) -> ProbeAttempt {
        ProbeAttempt {
            sequence,
            protocol: "socks5".into(),
            completed_at_ms: 0,
            duration_ms: 50,
            status,
            latency_ms: latency,
            error_code: error.map(str::to_owned),
        }
    }
    #[test]
    fn metrics_empty_mixed_and_failure_streak() {
        let empty = summarize_probe_history(&[]).unwrap();
        assert_eq!(empty.success_rate_percent, None);
        assert_eq!(empty.latency.avg_ms, None);
        assert!(!empty.failure_streak_may_be_longer);
        let rows = [
            row(5, None, None, Some("PROXY_CONNECT_FAILED")),
            row(4, Some(403), Some(999), Some("PROBE_HTTP_STATUS_FAILED")),
            row(3, Some(204), Some(10), None),
            row(2, Some(200), Some(20), None),
            row(1, Some(204), Some(100), None),
        ];
        let m = summarize_probe_history(&rows).unwrap();
        assert_eq!(
            (m.samples, m.successes, m.failures, m.consecutive_failures),
            (5, 3, 2, 2)
        );
        assert_eq!(m.success_rate_percent, Some(60.0));
        assert_eq!(m.latency.min_ms, Some(10));
        assert_eq!(m.latency.max_ms, Some(100));
        assert_eq!(m.latency.p50_ms, Some(20));
        assert_eq!(m.latency.p95_ms, Some(100));
        assert!((m.latency.avg_ms.unwrap() - 130.0 / 3.0).abs() < 0.0001);
        assert!(!m.failure_streak_may_be_longer);
        let failed = summarize_probe_history(&rows[..2]).unwrap();
        assert_eq!(failed.success_rate_percent, Some(0.0));
        assert_eq!(failed.latency.samples, 0);
        assert!(failed.failure_streak_may_be_longer);
    }
    #[test]
    fn percentile_nearest_rank_and_invalid_success() {
        let rows: Vec<_> = (1..=20)
            .map(|n| row(21 - n, Some(204), Some(n), None))
            .collect();
        let m = summarize_probe_history(&rows).unwrap();
        assert_eq!(m.latency.p50_ms, Some(10));
        assert_eq!(m.latency.p95_ms, Some(19));
        assert_eq!(m.latency.avg_ms, Some(10.5));
        assert!(summarize_probe_history(&[row(1, Some(204), None, None)]).is_err());
    }
}
