# Legacy Omarchy application routing mode resolution (P0)

Implemented in source; not a Rust production routing grant.

## Policy precedence and migration

- Existing records without routingMode retain historical group-before-app precedence, including original unmanaged launchers. No bulk migration or automatic changes to saved user rules.
- Explicit Application Proxy (Always use) overrides the group and keeps the selected profile and compatibility. Launch once is a separate explicit selection.
- Explicit Automatic inherits the group's saved connection, otherwise resolves to Follow System. It does not silently reuse a previously saved individual connection.
- Explicit Follow System overrides both individual and group proxy choices, starts no SOCKS engine, and uses the managed desktop wrapper even when no profile is selected.
- Clear individual routing policy restores inherited legacy behavior and restores the original desktop entry when no longer managed. A retained individual profile can be selected again; deleting it still requires clearing its saved reference.
- Unknown modes, missing selected profiles, Direct bypass and Network Proxy fail closed; the latter two cannot be saved via the new action. Exported legacy process rules are not equivalent to a verified Network Proxy; Follow System refuses a conflicting saved export rule.

The existing system TUN service and interface are observed immediately before Follow System launch. With an active TUN, inherited proxy environment and Electron proxy flags are removed and Electron receives --no-proxy-server. When TUN is known inactive, Electron follows its ordinary desktop proxy settings without that flag. Unknown/transitioning TUN status refuses launch. These are launch-time observations, not proof of egress, continuous containment, health or kill-switch coverage. TUN destination inclusions/exclusions still apply. The known installed Antigravity wrapper adapter is ported narrowly to source; arbitrary scripts may still reintroduce proxy settings. No existing app process is restarted.

The list DTO exposes configuredMode, effectiveMode, policySource, profile, routingReason, compatibility and blocked status. The UI shows the selected app-level proxy or labels the configured TUN profile as an unverified candidate, not an observed effective upstream. Existing Rust group-first reviewed policy semantics, storage and authorization remain unchanged; Rust integration must make precedence explicit before production admission.

## Verification

59 Python tests passed, including a policy matrix, unsupported-mode refusal, and actual CLI execution in disposable XDG state. The latter uses stubbed systemctl/ip status and a harmless local executable: verifies managed launcher creation and restoration, no engine spawn, cleaned argv/environment with active TUN, refusal during transition, and ordinary desktop settings with inactive TUN. Native QML file-picker and recovery harnesses passed. Rust regression: 330 passed, 0 failed, 16 default ignored; formatting and Clippy passed.

No installed plugin or real saved user state/network changed in this development task. Live plugin/source differences remain; reconcile and deploy by targeted merge with rollback, then test Antigravity/ChatGPT actual traffic and UI. Current tests do not certify external connectivity, arbitrary app confinement, runtime route verification or live UI layout of the new policy controls.
