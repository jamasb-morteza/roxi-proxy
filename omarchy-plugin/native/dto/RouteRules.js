.pragma library

function parseEnvelope(text, exitCode, exitStatus) {
    if (exitStatus !== 0 && exitStatus !== undefined) {
        return { error: "RULES_PROCESS_FAILED" }
    }
    let parsed
    try {
        parsed = JSON.parse(String(text || ""))
    } catch (_) {
        return { error: "INVALID_RESPONSE" }
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return { error: "INVALID_RESPONSE" }
    }
    if (parsed.ok === false) {
        const code = parsed.error && typeof parsed.error.code === "string"
            ? parsed.error.code
            : "RULES_ERROR"
        return { error: code }
    }
    if (parsed.ok !== true || exitCode !== 0 || !parsed.data || typeof parsed.data !== "object") {
        return { error: "INVALID_RESPONSE" }
    }
    return { data: parsed.data }
}

function decodeSnapshot(text, exitCode, exitStatus) {
    const env = parseEnvelope(text, exitCode, exitStatus)
    if (env.error) return env
    const d = env.data
    if (d.kind !== "rules") return { error: "INVALID_RESPONSE" }
    if (d.execution_authorized !== false || d.host_network_mutated !== false) {
        return { error: "UNSAFE_RESPONSE" }
    }
    const s = d.settings
    if (!s || typeof s !== "object"
        || typeof s.schema_initialized !== "boolean"
        || !Number.isInteger(s.revision) || s.revision < 0
        || !["global", "include_only"].includes(s.mode)
        || typeof s.local_bypass !== "boolean"
        || typeof s.iran_bypass !== "boolean"
        || !["provider_only", "split_by_rule", "block_all"].includes(s.dns_strategy)) {
        return { error: "INVALID_RESPONSE" }
    }
    if (!Array.isArray(d.rules) || !Array.isArray(d.conflicts)) {
        return { error: "INVALID_RESPONSE" }
    }
    for (const r of d.rules) {
        if (!r || typeof r !== "object"
            || typeof r.id !== "string"
            || !Number.isInteger(r.priority)
            || typeof r.enabled !== "boolean"
            || typeof r.scope !== "string"
            || !["include", "exclude", "block"].includes(r.action)
            || typeof r.matcher !== "string"
            || typeof r.matcher_kind !== "string") {
            return { error: "INVALID_RESPONSE" }
        }
    }
    for (const c of d.conflicts) {
        if (!c || typeof c !== "object"
            || typeof c.kind !== "string"
            || typeof c.severity !== "string"
            || typeof c.summary !== "string") {
            return { error: "INVALID_RESPONSE" }
        }
    }
    return { data: d }
}

function decodeInitialized(text, exitCode, exitStatus) {
    const env = parseEnvelope(text, exitCode, exitStatus)
    if (env.error) return env
    const d = env.data
    if (d.kind !== "initialized" || d.schema_version !== 12) {
        return { error: "INVALID_RESPONSE" }
    }
    return { data: d }
}

function decodeDecision(text, exitCode, exitStatus) {
    const env = parseEnvelope(text, exitCode, exitStatus)
    if (env.error) return env
    const d = env.data
    if (d.kind !== "decision") return { error: "INVALID_RESPONSE" }
    if (d.execution_authorized !== false
        || d.host_network_mutated !== false
        || d.silent_direct_fallback !== false) {
        return { error: "UNSAFE_RESPONSE" }
    }
    if (typeof d.target !== "string"
        || typeof d.dns_target !== "string"
        || typeof d.winning_tier !== "string"
        || typeof d.reason !== "string") {
        return { error: "INVALID_RESPONSE" }
    }
    return { data: d }
}
