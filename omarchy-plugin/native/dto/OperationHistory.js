.pragma library
.import "TransferProgress.js" as TransferProgress
.import "InstallerDiagnostics.js" as Diagnostics

const phases = ["discovering","bundled_payload","downloading","verifying","installing","installed","starting_service","enabling_service","service_ready","applying_maintenance"]
function timeValid(value) { return Number.isSafeInteger(value) && value >= 0 && value <= 253402300799999 }
function valid(snapshot) {
    if (!snapshot || snapshot.schema_version !== 1 || !Array.isArray(snapshot.records) || snapshot.records.length > 8) return false
    let lastId = 0
    for (const r of snapshot.records) {
        if (!r || !Number.isSafeInteger(r.id) || r.id <= lastId
            || !["install","update","repair","rollback","recover"].includes(r.kind)
            || !(r.version === null || (typeof r.version === "string" && /^[0-9][0-9A-Za-z.+-]{0,127}$/.test(r.version)))
            || !timeValid(r.started_at_ms) || !timeValid(r.updated_at_ms) || r.updated_at_ms < r.started_at_ms
            || !["unfinished","succeeded","failed"].includes(r.outcome)
            || !Array.isArray(r.phases) || r.phases.length > 16
            || !(r.transfer === null || (r.kind === "install" && TransferProgress.valid(r.transfer)))
            || (r.outcome === "failed" ? !Diagnostics.validHistoryError(r.error_code) : r.error_code !== null))
            return false
        let lastTime = r.started_at_ms
        for (const p of r.phases) {
            if (!p || !phases.includes(p.stage) || !timeValid(p.at_ms) || p.at_ms < lastTime || p.at_ms > r.updated_at_ms) return false
            lastTime = p.at_ms
        }
        lastId = r.id
    }
    return true
}
function entries(record) {
    if (!record) return []
    const result = record.phases.map(p => ({time:new Date(p.at_ms).toISOString(),severity:"info",code:p.stage}))
    if (record.outcome !== "unfinished") result.push({
        time:new Date(record.updated_at_ms).toISOString(),
        severity:record.outcome === "failed" ? "error" : "success",
        code:record.error_code || "COMMAND_SUCCEEDED"
    })
    return result
}
