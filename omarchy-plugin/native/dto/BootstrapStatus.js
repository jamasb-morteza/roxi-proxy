.pragma library
.import "ServiceStatus.js" as ServiceStatus
.import "MaintenancePlan.js" as MaintenancePlan
.import "OperationHistory.js" as OperationHistory

function failure(code) {
    return { state: "error", core_version: null, can_install: false,
        consent_required: false, detail: code, installation: null, service: null, ipc_protocol: null, maintenance: null, operation_history: null }
}

function decode(text, exitCode, exitStatus, installing = false) {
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
        || !(data.source === null || (installing && data.state === "ready"
             && ["bundled", "downloaded"].includes(data.source))))
        return failure("INVALID_RESPONSE")
    if (data.state === "ready" && (!data.core_version || data.detail !== "IPC_VERIFIED"))
        return failure("INVALID_RESPONSE")
    if ((data.can_install && (data.state !== "missing" || !data.consent_required))
        || (data.state !== "missing" && data.consent_required))
        return failure("INVALID_RESPONSE")
    const plan = data.installation ?? null
    if (plan !== null && (data.state !== "missing" || typeof plan.version !== "string"
        || !/^[0-9][0-9A-Za-z.+-]{0,127}$/.test(plan.version)
        || plan.target !== "linux-x86_64"
        || !["bundled", "online", "unavailable"].includes(plan.source)
        || !(plan.payload_bytes === null || (Number.isSafeInteger(plan.payload_bytes)
            && plan.payload_bytes > 0 && plan.payload_bytes <= 135000000))
        || !(plan.detail === null || (typeof plan.detail === "string" && /^[A-Z][A-Z0-9_]{0,79}$/.test(plan.detail)))
        || (plan.source === "bundled") !== (plan.payload_bytes !== null)
        || (plan.source === "unavailable") !== (plan.detail !== null)
        || (plan.source !== "unavailable") !== data.can_install))
        return failure("INVALID_RESPONSE")
    const service = data.service ?? null
    const protocol = data.ipc_protocol ?? null
    if (!ServiceStatus.nullableInteger(protocol,65535)
        || (protocol !== null && data.state !== "ready")
        || (service !== null && (!ServiceStatus.valid(service) || !["ready","installed_unverified","unresponsive"].includes(data.state))))
        return failure("INVALID_RESPONSE")
    const maintenance = data.maintenance ?? null
    if (maintenance !== null && !MaintenancePlan.valid(maintenance, data.state)) return failure("INVALID_RESPONSE")
    // Diagnostics are optional and cannot invalidate otherwise authoritative Core status.
    const history = OperationHistory.valid(data.operation_history) ? data.operation_history : null
    if (installing && data.state !== "ready") return failure("INVALID_RESPONSE")
    return { state: data.state, core_version: data.core_version,
        can_install: data.can_install && plan !== null, consent_required: data.consent_required,
        detail: data.detail, installation: plan, service: service, ipc_protocol: protocol, maintenance: maintenance, operation_history: history }
}
