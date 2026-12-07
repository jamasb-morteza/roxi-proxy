.pragma library

const actions = ["start", "stop", "restart", "enable", "disable"]

function nullableInteger(value, max) {
    return value === null || (Number.isSafeInteger(value) && value > 0 && value <= max)
}

function code(value) {
    return value === null || (typeof value === "string" && /^[A-Z][A-Z0-9_]{0,79}$/.test(value))
}

function version(value) {
    return value === null || (typeof value === "string" && /^[0-9][0-9A-Za-z.+-]{0,127}$/.test(value))
}

function valid(value) {
    if (!value || !["managed","absent","external","foreign","unknown"].includes(value.ownership)
        || !(value.active === null || ["active","inactive","failed","activating","deactivating","reloading","maintenance","refreshing"].includes(value.active))
        || !nullableInteger(value.main_pid, 4294967295) || !nullableInteger(value.ipc_protocol, 65535)
        || !(value.enabled === null || typeof value.enabled === "boolean")
        || !version(value.version) || !code(value.detail) || typeof value.ready !== "boolean"
        || !Array.isArray(value.actions) || value.actions.length > 5
        || !value.actions.every(action => actions.includes(action))
        || new Set(value.actions).size !== value.actions.length) return false
    if (value.ready && (value.ownership !== "managed" || value.active !== "active"
        || value.main_pid === null || value.ipc_protocol === null || value.version === null)) return false
    if (value.actions.length && (!["managed","absent"].includes(value.ownership) || !value.version || value.detail !== null)) return false
    if (value.actions.includes("start") && (value.ready || value.main_pid !== null || !["inactive","failed"].includes(value.active))) return false
    if (value.actions.some(a => a === "stop" || a === "restart") && !value.ready) return false
    if (value.actions.includes("enable") && (value.ownership !== "managed" || value.enabled !== false)) return false
    if (value.actions.includes("disable") && (value.ownership !== "managed" || value.enabled !== true)) return false
    return true
}

function decodeResult(text, exitCode, exitStatus, action) {
    if (exitStatus !== 0 || text.length > 65536) return "SERVICE_PROCESS_FAILED"
    let envelope
    try { envelope = JSON.parse(text) } catch (_) { return "INVALID_RESPONSE" }
    if (exitCode === 1 && envelope?.ok === false)
        return code(envelope.error?.code) && envelope.error.code ? envelope.error.code : "SERVICE_COMMAND_FAILED"
    const data = envelope?.data
    const expected = {start:"running",restart:"running",stop:"stopped",enable:"enabled",disable:"disabled"}
    if (exitCode !== 0 || envelope?.ok !== true || !data || data.state !== expected[action]
        || typeof data.ready !== "boolean" || typeof data.enabled !== "boolean" || !version(data.version) || !data.version
        || !nullableInteger(data.main_pid, 4294967295)) return "INVALID_RESPONSE"
    if (["start","restart"].includes(action) && (!data.ready || !data.main_pid)) return "INVALID_RESPONSE"
    if (action === "stop" && (data.ready || data.main_pid !== null)) return "INVALID_RESPONSE"
    if (action === "enable" && !data.enabled || action === "disable" && data.enabled) return "INVALID_RESPONSE"
    return ""
}
