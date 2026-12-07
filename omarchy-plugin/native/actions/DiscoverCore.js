.pragma library

function command(executableUrl) {
    const url = executableUrl.toString()
    if (!url.startsWith("file:///")) return []
    try {
        const path = decodeURIComponent(url.slice("file://".length))
        if (!path.startsWith("/") || path.includes("\u0000") || path.includes("\n") || path.includes("\r"))
            return []
        return [path, "status"]
    } catch (_) { return [] }
}
