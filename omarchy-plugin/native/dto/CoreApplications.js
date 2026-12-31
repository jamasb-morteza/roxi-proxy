.pragma library

function validId(id) {
    return typeof id === "string" && /^[0-9a-f]{32}$/.test(id)
}

function validAppId(id) {
    return typeof id === "string" && id.length > 0 && id.length <= 512 && !/[\x00-\x1f\x7f\r\n]/.test(id)
}

function validLabel(s) {
    if (typeof s !== "string" || !s.trim() || s.length > 160 || /[\x00-\x1f\x7f-\x9f]/.test(s)) return false
    try {
        return encodeURIComponent(s).replace(/%[0-9A-F]{2}/g, "x").length <= 160
    } catch (_) {
        return false
    }
}

function decodeInventory(raw, code, status) {
    if (status !== 0 || typeof raw !== "string" || raw.length > 2097152) {
        return { error: "APP_PROCESS_FAILED" }
    }
    let e
    try {
        e = JSON.parse(raw)
    } catch (_) {
        return { error: "INVALID_RESPONSE" }
    }
    if (e?.schema_version !== 1) return { error: "INVALID_RESPONSE" }
    if (code !== 0 || e.ok !== true) {
        const c = e?.error?.code
        return { error: typeof c === "string" && /^[A-Z_]{1,64}$/.test(c) ? c : "APP_REQUEST_FAILED" }
    }
    const d = e.data
    if (!d || !Array.isArray(d.applications) || !Array.isArray(d.groups)) {
        return { error: "INVALID_RESPONSE" }
    }
    const savedApps = []
    const availableApps = []
    for (const entry of d.applications) {
        const a = entry?.application
        if (!a || !validAppId(a.id)) continue
        const item = {
            id: a.id,
            label: String(entry.label_override || a.label || a.id),
            icon: String(a.icon || "application-x-executable"),
            source: String(a.source || "unknown"),
            desktopFile: a.desktop_file || "",
            executable: a.executable || "",
            saved: entry.saved === true,
            revision: Number.isSafeInteger(entry.revision) ? entry.revision : 0,
            groupId: entry.group_id || "",
            groupLabel: entry.group_label || "",
            individualPolicy: entry.individual_policy || null,
            effectivePolicy: entry.effective_policy || null,
            runtime: a.runtime || null
        }
        if (item.saved) savedApps.push(item)
        else availableApps.push(item)
    }
    const groups = {}
    const groupMeta = {}
    for (const g of d.groups) {
        if (!g || !validId(g.id) || !Number.isSafeInteger(g.revision) || g.revision < 1) continue
        groups[g.id] = String(g.label || g.id)
        groupMeta[g.id] = {
            id: g.id,
            revision: g.revision,
            label: String(g.label || g.id),
            members: Number.isSafeInteger(g.members) ? g.members : 0,
            policy: g.policy || null
        }
    }
    return {
        initialized: d.initialized === true,
        savedApps: savedApps,
        availableApps: availableApps,
        groups: groups,
        groupMeta: groupMeta,
        error: ""
    }
}

function decodeMutation(raw, code, status) {
    if (status !== 0 || typeof raw !== "string" || raw.length > 65536) {
        return { error: "APP_PROCESS_FAILED" }
    }
    let e
    try {
        e = JSON.parse(raw)
    } catch (_) {
        return { error: "INVALID_RESPONSE" }
    }
    if (e?.schema_version !== 1) return { error: "INVALID_RESPONSE" }
    if (code !== 0 || e.ok !== true) {
        const c = e?.error?.code
        return { error: typeof c === "string" && /^[A-Z_]{1,64}$/.test(c) ? c : "APP_REQUEST_FAILED" }
    }
    return { data: e.data, error: "" }
}
