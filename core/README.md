# RoxiProxy Core

Rust workspace: domain core, CLI, IPC and daemon crates. IPC and daemon are reserved scaffolds; they do not yet provide runtime behavior.

Development checks (from this directory):

    cargo fmt --all -- --check
    cargo test --workspace --locked --offline
    cargo clippy --workspace --all-targets --locked --offline -- -D warnings
    cargo run --locked --offline -p roxiproxy-cli -- --version

RP-01.01–03 complete; next RP-01.04 versioned IPC and Unix socket transport. See ../docs/ROADMAP.md.
