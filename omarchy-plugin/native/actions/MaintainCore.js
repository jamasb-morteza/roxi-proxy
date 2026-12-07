.pragma library
.import "DiscoverCore.js" as DiscoverCore

function command(executableUrl, bundleUrl, report, action, target, consent) {
    if (consent !== true || typeof target !== "string" || !report.maintenance) return []
    const plan = report.maintenance
    const path = DiscoverCore.localPath(executableUrl)
    const bundle = DiscoverCore.localPath(bundleUrl)
    if (!path || !bundle) return []
    if (action === "recover" && report.state === "recovery_required" && plan.recovery_version === target)
        return [path,"recover","--consent"]
    if (!["ready","installed_unverified"].includes(report.state)) return []
    if (action === "update" && plan.update_version === target
        || action === "repair" && plan.repair_available && plan.current_version === target)
        return [path,action,"--bundle",bundle,"--consent"]
    if (action === "rollback" && plan.rollback_versions.includes(target))
        return [path,"rollback","--version",target,"--consent"]
    return []
}
