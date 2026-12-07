.pragma library
.import "DiscoverCore.js" as DiscoverCore

function command(executableUrl, report, action, consent) {
    if (consent !== true || !["start","stop","restart","enable","disable"].includes(action)
        || !report.service?.actions?.includes(action)) return []
    const path = DiscoverCore.localPath(executableUrl)
    return path ? [path, "service", action, "--consent"] : []
}
