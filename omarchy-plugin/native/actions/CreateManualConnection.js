.pragma library
function command(home, operation, reviewToken, consent) {
    if (!["preview", "create"].includes(operation)) return []
    if (typeof home !== "string" || !home.startsWith("/") || /[\x00\r\n]/.test(home)) return []
    const args = [home.replace(/\/$/, "") + "/.local/bin/roxiproxy", "profile"]
    if (operation === "preview") {
        args.push("preview-manual")
    } else {
        if (consent !== true || typeof reviewToken !== "string" || !/^[0-9a-f]{64}$/.test(reviewToken)) return []
        args.push("create-manual", "--review-token", reviewToken, "--consent")
    }
    return args.concat(["--json"])
}

function discoverHostKeyCommand(home, host, port) {
    if (typeof home !== "string" || !home.startsWith("/") || /[\x00\r\n]/.test(home)) return []
    const h = String(host ?? "").trim()
    const p = String(port ?? "").trim()
    if (!h || h.length > 253 || h.startsWith("-") || /[\s\x00-\x1f\x7f]/.test(h)) return []
    if (!/^[0-9]{1,5}$/.test(p)) return []
    const portNum = Number(p)
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return []
    return [
        home.replace(/\/$/, "") + "/.local/bin/roxiproxy",
        "profile",
        "ssh-discover-host-key",
        "--host", h,
        "--port", String(portNum),
        "--json"
    ]
}
