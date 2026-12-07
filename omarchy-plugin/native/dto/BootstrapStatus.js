.pragma library

function failure(code) {
    return { state: "error", core_version: null, can_install: false,
        consent_required: false, detail: code }
}

function decode(text, exitCode, exitStatus) {
    if (exitStatus !== 0 || text.length > 65536)
        return failure("BOOTSTRAP_PROCESS_FAILED")
    let envelope
    try { envelope = JSON.parse(text) } catch (_) { return failure("INVALID_RESPONSE") }
    if (!envelope || typeof envelope !== "object")
        return failure("INVALID_RESPONSE")
    if (envelope.ok === false && exitCode === 1) {
        const code = envelope.error?.code
        return failure(typeof code === "string" && /^[A-Z][A-Z0-9_]{0,79}$/.test(code)
            ? code : "BOOTSTRAP_FAILED")
    }
    const data = envelope.data
    const states = ["ready", "recovery_required", "installed_unverified", "missing",
        "conflict", "incompatible", "unresponsive", "runtime_unavailable", "unsafe_runtime"]
    if (exitCode !== 0 || envelope.ok !== true || !data || !states.includes(data.state)
        || typeof data.can_install !== "boolean" || typeof data.consent_required !== "boolean"
        || !(data.core_version === null || (typeof data.core_version === "string" && data.core_version.length <= 128))
        || !(data.detail === null || (typeof data.detail === "string" && /^[A-Z][A-Z0-9_]{0,79}$/.test(data.detail)))
        || data.source !== null)
        return failure("INVALID_RESPONSE")
    if (data.state === "ready" && (!data.core_version || data.detail !== "IPC_VERIFIED"))
        return failure("INVALID_RESPONSE")
    if ((data.can_install && (data.state !== "missing" || !data.consent_required))
        || (data.state !== "missing" && data.consent_required))
        return failure("INVALID_RESPONSE")
    return { state: data.state, core_version: data.core_version, can_install: data.can_install,
        consent_required: data.consent_required, detail: data.detail }
}
