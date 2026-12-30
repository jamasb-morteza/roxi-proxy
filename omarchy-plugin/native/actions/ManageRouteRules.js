.pragma library

function validMode(value) {
    return value === "global" || value === "include_only"
}

function validDnsStrategy(value) {
    return value === "provider_only" || value === "split_by_rule" || value === "block_all"
}

function validAction(value) {
    return value === "include" || value === "exclude" || value === "block"
}

function validScope(value) {
    if (value === "whole_device") return true
    if (typeof value !== "string") return false
    return /^(group|app):[A-Za-z0-9._:-]{1,128}$/.test(value)
}

function validMatcher(value) {
    if (typeof value !== "string") return false
    const trimmed = value.trim()
    if (!trimmed || trimmed.length > 253) return false
    return !/[\x00-\x20\x7f]/.test(trimmed)
}

function validPriority(value) {
    return Number.isInteger(value) && value >= 0 && value <= 65535
}

function validRevision(value) {
    return Number.isInteger(value) && value >= 0
}

function validRuleId(value) {
    return typeof value === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(value)
}

function command(home, operation, params) {
    if (typeof home !== "string" || !home.startsWith("/") || /[\x00\r\n]/.test(home)) return []
    const bin = home.replace(/\/$/, "") + "/.local/bin/roxiproxy"
    const p = params || {}

    if (operation === "show") {
        return [bin, "routing", "rules-show", "--json"]
    }
    if (operation === "init") {
        if (p.consent !== true) return []
        return [bin, "routing", "rules-init", "--consent", "--json"]
    }
    if (operation === "set") {
        if (p.consent !== true || !validRevision(p.expectedRevision)) return []
        if (!validMode(p.mode) || !validDnsStrategy(p.dnsStrategy)) return []
        if (typeof p.localBypass !== "boolean" || typeof p.iranBypass !== "boolean") return []
        return [
            bin, "routing", "rules-set",
            "--expected-revision", String(p.expectedRevision),
            "--mode", p.mode,
            "--local-bypass", p.localBypass ? "true" : "false",
            "--iran-bypass", p.iranBypass ? "true" : "false",
            "--dns-strategy", p.dnsStrategy,
            "--consent", "--json"
        ]
    }
    if (operation === "add") {
        if (p.consent !== true || !validRevision(p.expectedRevision)) return []
        if (!validScope(p.scope) || !validAction(p.action) || !validMatcher(p.matcher)) return []
        const priority = p.priority === undefined ? 100 : p.priority
        if (!validPriority(priority)) return []
        return [
            bin, "routing", "rules-add",
            "--expected-revision", String(p.expectedRevision),
            "--scope", p.scope,
            "--action", p.action,
            "--matcher", p.matcher.trim(),
            "--priority", String(priority),
            "--consent", "--json"
        ]
    }
    if (operation === "remove") {
        if (p.consent !== true || !validRevision(p.expectedRevision) || !validRuleId(p.ruleId)) return []
        return [
            bin, "routing", "rules-remove",
            "--expected-revision", String(p.expectedRevision),
            "--rule-id", p.ruleId,
            "--consent", "--json"
        ]
    }
    if (operation === "evaluate") {
        const target = typeof p.target === "string" ? p.target.trim() : ""
        if (!validMatcher(target)) return []
        const args = [bin, "routing", "rules-evaluate"]
        if (p.isIp === true) args.push("--ip", target)
        else args.push("--domain", target)
        if (p.isUdp === true) args.push("--udp")
        if (p.isDns === true) args.push("--dns")
        args.push("--json")
        return args
    }
    return []
}
