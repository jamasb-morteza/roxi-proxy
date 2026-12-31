.pragma library
function decodeWholeDevice(raw, code, status) {
    if (status !== 0 || code !== 0 || typeof raw !== "string" || raw.length > 16384) return null
    let env
    try { env = JSON.parse(raw) } catch (_) { return null }
    if (env?.schema_version !== 1 || env.ok !== true || !env.data) return null
    const d = env.data
    if (d.kind !== "whole_device" || typeof d.schema_initialized !== "boolean"
        || typeof d.enabled !== "boolean" || typeof d.lan_bypass !== "boolean"
        || typeof d.dns_mode !== "string" || typeof d.execution_authorized !== "boolean"
        || typeof d.host_network_mutated !== "boolean") return null
    return {
        schema_initialized: d.schema_initialized,
        enabled: d.enabled,
        profile_label: typeof d.profile_label === "string" ? d.profile_label : "",
        lan_bypass: d.lan_bypass,
        dns_mode: d.dns_mode,
        execution_authorized: d.execution_authorized,
        host_network_mutated: d.host_network_mutated
    }
}
function decodeSavedAppsCount(raw, code, status) {
    if (status !== 0 || code !== 0 || typeof raw !== "string" || raw.length > 32768) return -1
    let env
    try { env = JSON.parse(raw) } catch (_) { return -1 }
    if (env?.schema_version !== 1 || env.ok !== true || !env.data) return -1
    const d = env.data
    if (d.kind !== "preflight_apps" || !Array.isArray(d.apps)) return -1
    return d.apps.length
}
