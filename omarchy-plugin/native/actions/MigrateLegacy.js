.pragma library

function validLegacyDir(dir) {
    if (dir === null || dir === undefined || dir === "") return true
    return typeof dir === "string" &&
        dir.length <= 1024 &&
        dir.startsWith("/") &&
        !/[\x00\r\n]/.test(dir) &&
        !/(^|\/)\.\.(\/|$)/.test(dir)
}

function command(home, operation, legacyDir, reviewToken, consent) {
    if (!["preview", "apply"].includes(operation)) return []
    if (typeof home !== "string" || !home.startsWith("/") || /[\x00\r\n]/.test(home)) return []
    if (!validLegacyDir(legacyDir)) return []
    const args = [home.replace(/\/$/, "") + "/.local/bin/roxiproxy", "migrate"]
    if (operation === "preview") {
        args.push("preview-legacy")
    } else {
        if (consent !== true || typeof reviewToken !== "string" || !/^[0-9a-f]{64}$/.test(reviewToken)) {
            return []
        }
        args.push("apply-legacy", "--review-token", reviewToken, "--consent")
    }
    if (typeof legacyDir === "string" && legacyDir.length > 0) {
        args.push("--legacy-dir", legacyDir)
    }
    return args.concat(["--json"])
}
