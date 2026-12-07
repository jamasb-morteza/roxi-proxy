use crate::{adapters::find_binaries, dto::DiscoveryResponse};
use roxiproxy_core::paths::AppPaths;

pub async fn discover_core(paths: &AppPaths) -> DiscoveryResponse {
    let (cli, daemon) = tokio::join!(
        find_binaries(paths, "roxiproxy"),
        find_binaries(paths, "roxiproxy-daemon")
    );
    let installation = match (cli.is_empty(), daemon.is_empty()) {
        (true, true) => "missing",
        (_, true) | (true, _) => "partial",
        (false, false) => "candidate",
    };
    let mut warnings = Vec::new();
    if installation == "partial" {
        warnings.push("INCOMPLETE_INSTALLATION");
    }
    if cli.iter().chain(&daemon).any(|c| !c.identity_verified) {
        warnings.push("UNVERIFIED_BINARY_CANDIDATES");
    }
    DiscoveryResponse {
        client_version: roxiproxy_core::CORE_VERSION,
        cli,
        daemon,
        installation,
        warnings,
    }
}
