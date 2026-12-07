.pragma library
.import "ServiceStatus.js" as ServiceStatus

function valid(plan, state) {
    if (!plan || !ServiceStatus.version(plan.current_version)
        || !ServiceStatus.version(plan.update_version) || !ServiceStatus.version(plan.recovery_version)
        || typeof plan.repair_available !== "boolean" || !Array.isArray(plan.rollback_versions)
        || plan.rollback_versions.length > 5
        || !plan.rollback_versions.every(v => v !== null && ServiceStatus.version(v))
        || new Set(plan.rollback_versions).size !== plan.rollback_versions.length) return false
    const ordinary = plan.update_version !== null || plan.repair_available || plan.rollback_versions.length > 0
    if ((ordinary || plan.recovery_version !== null) && !plan.current_version) return false
    if (ordinary && !["ready","installed_unverified"].includes(state)) return false
    if (plan.recovery_version !== null && state !== "recovery_required") return false
    if (ordinary && plan.recovery_version !== null) return false
    return !plan.rollback_versions.includes(plan.current_version)
        && (plan.update_version === null || plan.update_version !== plan.current_version)
}

function decodeResult(text, exitCode, exitStatus, action, target) {
    if (exitStatus !== 0 || text.length > 65536) return "MAINTENANCE_PROCESS_FAILED"
    let envelope
    try { envelope = JSON.parse(text) } catch (_) { return "INVALID_RESPONSE" }
    if (exitCode === 1 && envelope?.ok === false)
        return envelope.error?.code && ServiceStatus.code(envelope.error.code) ? envelope.error.code : "MAINTENANCE_FAILED"
    const data = envelope?.data
    if (exitCode !== 0 || envelope?.ok !== true || !data || data.ready !== true || data.version !== target)
        return "INVALID_RESPONSE"
    if (action === "recover") {
        if (!["repair_recovered","previous_version_restored"].includes(data.state)
            || !Number.isSafeInteger(data.cleaned) || data.cleaned < 0
            || !Number.isSafeInteger(data.retained) || data.retained < 0) return "INVALID_RESPONSE"
    } else {
        const expected = {update:"updated",repair:"repaired",rollback:"rolled_back"}
        if (data.state !== expected[action] || !data.previous_version || !ServiceStatus.version(data.previous_version))
            return "INVALID_RESPONSE"
    }
    return ""
}
