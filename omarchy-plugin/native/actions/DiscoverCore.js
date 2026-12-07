.pragma library

function localPath(value) {
    const url = value.toString()
    if (!url.startsWith("file:///")) return ""
    try {
        const path = decodeURIComponent(url.slice("file://".length))
        if (!path.startsWith("/") || path.includes("\u0000") || path.includes("\n") || path.includes("\r"))
            return ""
        return path
    } catch (_) { return "" }
}

function command(executableUrl, bundleUrl) {
    const path = localPath(executableUrl)
    const bundle = localPath(bundleUrl)
    return path && bundle ? [path, "status", "--bundle", bundle] : []
}
