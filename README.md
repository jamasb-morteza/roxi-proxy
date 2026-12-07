# RoxiProxy

Product workspace for a reusable Rust core, the Omarchy QML plugin, and a future GPUI desktop application.

- `core/`: independent Rust core (workspace foundation implemented).
- `omarchy-plugin/`: source-only snapshot of the existing installed plugin, migration baseline; not yet the new self-bootstrapping implementation.
- `docs/ROADMAP.md`: implementation stages and acceptance criteria.

The installed jamasb.app-proxy plugin (ID: `jamasb.app-proxy`) remains unchanged. The bundled sing-box executable, caches, personal configuration and runtime data are intentionally not copied. The baseline may therefore need an externally available sing-box for actual use. No new Git repository, branch or worktree has been created.
