# RoxiProxy Core

Rust workspace: domain core, CLI, IPC and daemon crates. IPC provides a tested Unix transport, hello and ping; the Linux daemon supports a private socket, single-instance lifecycle and graceful shutdown. CLI discover/status/doctor/ping provide read-only discovery and real IPC health.

Development checks (from this directory):

    cargo fmt --all -- --check
    cargo test --workspace --locked --offline
    cargo clippy --workspace --all-targets --locked --offline -- -D warnings
    cargo run --locked --offline -p roxiproxy-cli -- --version

RP-01.01–06 complete; next RP-01.07 events, cancellation and integration. See ../docs/ROADMAP.md.
