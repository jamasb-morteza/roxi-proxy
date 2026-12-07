# RoxiProxy engineering rules

- Action-Based Architecture + DTO is the default across Rust, QML, future GPUI and all providers.
- Put even one action in actions/, one DTO in dto/, one model in models/, and one handler in handlers/. Create folders only when needed.
- Actions own use cases; handlers/controllers translate input and invoke actions; DTOs are transport/application boundary data, never persistence/domain models.
- Keep main.rs a bootstrap entrypoint. Use explicit typed inputs/outputs, small modules, dependency injection, traits/contracts and adapters where useful. Avoid speculative abstractions.
- Use snake_case files/functions and PascalCase Rust types. Prefer typed errors, validate boundaries, redact credentials and avoid fake success.
- Keep the installed legacy plugin and real user data/network unchanged during development; use isolated test fixtures.
- Work on existing main only. Never create another branch or worktree without explicit user instruction. Preserve unrelated changes.
- For each task run offline locked tests, formatting and Clippy; record evidence/limitations in roadmap, make a focused commit. Do not push without a configured authorized remote.
- See docs/ARCHITECTURE.md and docs/ROADMAP.md.
- Treat docs/FEATURES.md as canonical feature inventory; reconcile each task with the Roadmap and preserve other agents' changes. Record legacy claims separately from independently verified Rust evidence.
- Provider capabilities, exact-route probes, fail-closed launch/recovery, network safety and rollback are product invariants; mock tests never certify live traffic. Use versioned IPC for external providers and events.
