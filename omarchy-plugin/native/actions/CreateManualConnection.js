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
