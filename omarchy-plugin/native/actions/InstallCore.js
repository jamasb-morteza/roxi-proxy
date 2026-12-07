.pragma library
.import "DiscoverCore.js" as DiscoverCore

function command(executableUrl, bundleUrl, report, consent) {
    if (consent !== true || report.state !== "missing" || report.can_install !== true
        || report.consent_required !== true || !report.installation) return []
    const path = DiscoverCore.localPath(executableUrl)
    const bundle = DiscoverCore.localPath(bundleUrl)
    if (!path || !bundle) return []
    const source = report.installation.source
    if (source !== "bundled" && source !== "online") return []
    const args = [path, "install", "--bundle", bundle, "--consent"]
    if (source === "bundled") args.push("--offline")
    return args
}
