# RoxiProxy Core

Rust workspace: domain core, CLI, IPC and daemon crates. IPC provides a tested Unix transport, hello and ping; daemon is still a reserved scaffold.

Development checks (from this directory):

    cargo fmt --all -- --check
    cargo test --workspace --locked --offline
    cargo clippy --workspace --all-targets --locked --offline -- -D warnings
    cargo run --locked --offline -p roxiproxy-cli -- --version

RP-01.01–04 complete; next RP-01.05 daemon lifecycle. See ../docs/ROADMAP.md.
