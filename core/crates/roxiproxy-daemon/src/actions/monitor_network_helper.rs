use std::{path::PathBuf, time::Duration};

const HELPER_UID: u32 = 0;
const PROBE_DEADLINE: Duration = Duration::from_secs(1);
const PROBE_INTERVAL: Duration = Duration::from_secs(5);
pub const HELPER_SOCKET: &str = "/run/roxiproxy/network-helper.sock";

/// Observe the independently managed root helper without making daemon
/// startup depend on it. Only a root-owned, mutation-disabled status is ready.
pub async fn monitor_network_helper(path: PathBuf) {
    let mut interval = tokio::time::interval(PROBE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut previous = None;
    loop {
        interval.tick().await;
        let ready = roxiproxy_ipc::adapters::network_helper_status_for_peer(
            &path,
            HELPER_UID,
            None,
            PROBE_DEADLINE,
        )
        .await
        .is_ok();
        if previous != Some(ready) {
            if ready {
                tracing::info!(
                    socket = %path.display(),
                    "privileged network helper is ready; route mutation remains disabled"
                );
            } else {
                tracing::warn!(
                    socket = %path.display(),
                    "privileged network helper is unavailable; application routing remains disabled"
                );
            }
            previous = Some(ready);
        }
    }
}
