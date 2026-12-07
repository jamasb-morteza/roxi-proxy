# RoxiProxy Core

Rust workspace: domain core, CLI, IPC, daemon, release verification and installer crates. IPC provides a tested Unix transport, hello and ping; the Linux daemon supports a private socket, single-instance lifecycle and graceful shutdown. CLI discover/status/doctor/ping provide read-only discovery and real IPC health. Protocol 2 adds bounded daemon event streaming and explicit subscription cancellation; protocol 1 remains compatible.

Development checks (from this directory):

    cargo fmt --all -- --check
    cargo test --workspace --locked --offline
    cargo clippy --workspace --all-targets --locked --offline -- -D warnings
    cargo run --locked --offline -p roxiproxy-cli -- --version

RP-01.01–07 Linux development foundation complete; RP-02.01–02 development release verification and initial atomic installation complete; next RP-02.03 bootstrap and consent. See ../docs/ATOMIC_INSTALLATION.md. See ../docs/ROADMAP.md.
