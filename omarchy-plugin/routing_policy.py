"""Resolve legacy launch policy without changing persisted rules or claiming kernel coverage."""
MODES = {"automatic", "follow_system", "application_proxy", "network_proxy", "direct"}


def resolve(state, app, tun=None):
    configured = app.get("routingMode")
    group = state.get("appGroupSettings", {}).get(app.get("group")) or {}
    # Preserve historical group-first behavior for records without a mode.
    # An explicit individual policy is an opt-in override.
    source = "application"
    mode = configured if configured is not None else "automatic"
    rule = app
    if configured is None:
        if group.get("profile"):
            source, mode, rule = "group", "application_proxy", group
        elif app.get("profile"):
            mode = "application_proxy"
        else:
            source, mode = "system", "unmanaged"
    elif configured == "automatic":
        if group.get("profile"):
            source, mode, rule = "group", "application_proxy", group
        else:
            source, mode = "system", "follow_system"
    elif configured == "follow_system":
        source = "application"
    profile = rule.get("profile") if mode == "application_proxy" else None
    blocked = mode in {"direct", "network_proxy"} or mode not in {"application_proxy", "follow_system", "unmanaged"}
    if configured is not None and configured not in MODES:
        blocked = True
    if mode == "application_proxy" and profile not in state.get("profiles", {}):
        blocked = True
    # Exported historical process rules may independently route the app.
    # They are not managed/attested by this resolver.
    if mode == "follow_system" and (app.get("path") or app.get("systemProfile")):
        blocked = True
    reason = {
        "application_proxy": "Saved group connection" if source == "group" else "Saved application connection",
        "follow_system": "No app-level proxy; follow OS routing",
        "unmanaged": "Original launcher; OS/app settings unchanged",
        "network_proxy": "Network Proxy is not available",
        "direct": "Direct bypass is not available",
    }.get(mode, "Unknown policy")
    if blocked and mode == "application_proxy":
        reason = "Selected profile is missing; launch refused"
    elif blocked and mode == "follow_system":
        reason = "Clear the legacy exported process rule before using Follow System"
    if mode == "follow_system" and not blocked and tun is not None and (
        not tun.get("known") or (tun.get("serviceActive") or tun.get("interfaceUp")) and not tun.get("active")
    ):
        blocked = True
        reason = "Whole Device state is uncertain; launch refused"
    tun = tun or {}
    if mode in {"follow_system", "unmanaged"} and not blocked:
        if tun.get("active"):
            reason += "; Whole Device active (destination rules still apply)"
        elif tun.get("known") and not tun.get("serviceActive") and not tun.get("interfaceUp"):
            reason += "; Whole Device inactive"
        else:
            reason += "; Whole Device state uncertain"
    return {"configuredMode": configured if configured is not None else "legacy", "effectiveMode": "blocked" if blocked else mode,
            "policySource": source, "profile": profile, "electron": rule.get("electron", False if configured is None or source == "group" else "auto"),
            "managed": blocked or mode != "unmanaged", "blocked": blocked, "routingReason": reason,
            "systemProfileCandidate": state.get("systemTun", {}).get("profile") if tun.get("active") else None}


def set_mode(state, app, mode):
    if mode not in {"automatic", "follow_system"}:
        raise ValueError("Choose Automatic or Follow System; use Always use for App Proxy.")
    if app.get("path") or app.get("systemProfile"):
        raise ValueError("Clear the legacy exported process rule first.")
    app["routingMode"] = mode
    # Keep saved app profile for explicit re-selection; Automatic never silently uses it.
