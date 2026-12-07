# RoxiProxy

Product workspace for a reusable Rust core, the Omarchy QML plugin, and a future GPUI desktop application.

- `core/`: independent Rust core (workspace foundation implemented).
- `omarchy-plugin/`: source-only snapshot of the existing installed plugin, migration baseline; not yet the new self-bootstrapping implementation.
- `docs/ROADMAP.md`: implementation stages and acceptance criteria.
- `docs/FEATURES.md`: canonical feature inventory and acceptance scope.

The installed jamasb.app-proxy plugin (ID: `jamasb.app-proxy`) remains unchanged. The bundled sing-box executable, caches, personal configuration and runtime data are intentionally not copied. The baseline may therefore need an externally available sing-box for actual use. The repository uses main; no additional branch or worktree has been created.
