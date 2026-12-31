.pragma library
.import "../dto/CoreApplications.js" as DTO

function baseBin(home) {
    if (typeof home !== "string" || !home.startsWith("/") || /[\x00\r\n]/.test(home)) return ""
    return home.replace(/\/$/, "") + "/.local/bin/roxiproxy"
}

function listCommand(home, fast) {
    const bin = baseBin(home)
    if (!bin) return []
    const args = [bin, "application", "list"]
    if (fast !== false) args.push("--fast")
    args.push("--json")
    return args
}

function mutationCommand(home, op, request, consent) {
    if (consent !== true || !request) return []
    const bin = baseBin(home)
    if (!bin) return []
    if (op === "add") {
        if (!DTO.validAppId(request.id)) return []
        return [bin, "application", "add", request.id, "--consent", "--json"]
    }
    if (op === "rename") {
        if (!DTO.validAppId(request.id) || !Number.isSafeInteger(request.revision) || request.revision < 1 || !DTO.validLabel(request.label)) return []
        return [bin, "application", "rename", request.id, "--revision", String(request.revision), "--label", request.label.trim(), "--consent", "--json"]
    }
    if (op === "remove") {
        if (!DTO.validAppId(request.id) || !Number.isSafeInteger(request.revision) || request.revision < 1) return []
        return [bin, "application", "remove", request.id, "--revision", String(request.revision), "--consent", "--json"]
    }
    if (op === "group-create") {
        if (!DTO.validLabel(request.label)) return []
        return [bin, "application", "group-create", "--label", request.label.trim(), "--consent", "--json"]
    }
    if (op === "group-rename") {
        if (!DTO.validId(request.id) || !Number.isSafeInteger(request.revision) || request.revision < 1 || !DTO.validLabel(request.label)) return []
        return [bin, "application", "group-rename", request.id, "--revision", String(request.revision), "--label", request.label.trim(), "--consent", "--json"]
    }
    if (op === "group-delete") {
        if (!DTO.validId(request.id) || !Number.isSafeInteger(request.revision) || request.revision < 1) return []
        return [bin, "application", "group-delete", request.id, "--revision", String(request.revision), "--consent", "--json"]
    }
    if (op === "group-assign") {
        if (!DTO.validAppId(request.id) || !Number.isSafeInteger(request.revision) || request.revision < 1) return []
        const args = [bin, "application", "group-assign", request.id, "--revision", String(request.revision)]
        if (request.group) {
            if (!DTO.validId(request.group)) return []
            args.push("--group", request.group)
        }
        return args.concat(["--consent", "--json"])
    }
    if (op === "set-group-rule") {
        if (!DTO.validId(request.id) || !Number.isSafeInteger(request.revision) || request.revision < 1) return []
        if (!DTO.validId(request.profileId) || !Number.isSafeInteger(request.profileRevision) || request.profileRevision < 1) return []
        return [
            bin, "application", "set-group-rule", request.id,
            "--revision", String(request.revision),
            "--mode", "application_proxy",
            "--profile-id", request.profileId,
            "--profile-revision", String(request.profileRevision),
            "--compatibility", String(request.compatibility || "auto"),
            "--consent", "--json"
        ]
    }
    if (op === "clear-group-rule") {
        if (!DTO.validId(request.id) || !Number.isSafeInteger(request.revision) || request.revision < 1) return []
        return [bin, "application", "clear-group-rule", request.id, "--revision", String(request.revision), "--consent", "--json"]
    }
    if (op === "set-rule") {
        if (!DTO.validAppId(request.id) || !Number.isSafeInteger(request.revision) || request.revision < 1) return []
        if (!DTO.validId(request.profileId) || !Number.isSafeInteger(request.profileRevision) || request.profileRevision < 1) return []
        return [
            bin, "application", "set-rule", request.id,
            "--revision", String(request.revision),
            "--mode", "application_proxy",
            "--profile-id", request.profileId,
            "--profile-revision", String(request.profileRevision),
            "--compatibility", String(request.compatibility || "auto"),
            "--consent", "--json"
        ]
    }
    if (op === "clear-rule") {
        if (!DTO.validAppId(request.id) || !Number.isSafeInteger(request.revision) || request.revision < 1) return []
        return [bin, "application", "clear-rule", request.id, "--revision", String(request.revision), "--consent", "--json"]
    }
    return []
}
