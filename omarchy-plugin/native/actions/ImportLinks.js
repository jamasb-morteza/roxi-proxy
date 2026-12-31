.pragma library

function command(home, operation, options) {
    if (!["preview", "apply"].includes(operation)) return []
    if (typeof home !== "string" || !home.startsWith("/") || /[\x00\r\n]/.test(home)) return []
    const bin = home.replace(/\/$/, "") + "/.local/bin/roxiproxy"
    const args = [bin, "profile", operation === "preview" ? "preview-links" : "apply-links"]
    if (options?.file) {
        const f = String(options.file)
        if (!f.startsWith("/") || /[\x00\r\n]/.test(f)) return []
        args.push("--file", f)
    }
    if (options?.label) {
        const lbl = String(options.label).trim()
        if (lbl && lbl.length <= 160 && !/[\x00-\x1f\x7f\r\n]/.test(lbl)) {
            args.push("--label", lbl)
        }
    }
    if (operation === "apply") {
        if (options?.consent !== true || typeof options?.reviewToken !== "string" || !/^[0-9a-f]{64}$/.test(options.reviewToken)) {
            return []
        }
        args.push("--review-token", options.reviewToken, "--consent")
    }
    return args.concat(["--json"])
}

function clientCommand(home, operation, client, path, reviewToken, consent) {
    if (!["preview", "apply"].includes(operation) || !["throne", "v2rayn"].includes(client)) return []
    if (typeof home !== "string" || !home.startsWith("/") || /[\x00\r\n]/.test(home)) return []
    const bin = home.replace(/\/$/, "") + "/.local/bin/roxiproxy"
    const args = [bin, "profile", operation === "preview" ? "preview-client" : "apply-client", client]
    if (path) {
        const p = String(path).trim()
        if (!p.startsWith("/") || /[\x00\r\n]/.test(p)) return []
        args.push("--path", p)
    }
    if (operation === "apply") {
        if (consent !== true || typeof reviewToken !== "string" || !/^[0-9a-f]{64}$/.test(reviewToken)) {
            return []
        }
        args.push("--review-token", reviewToken, "--consent")
    }
    return args.concat(["--json"])
}
