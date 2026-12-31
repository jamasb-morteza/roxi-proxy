.pragma library
function latest(profile, saved, history) {
    if (!profile) return null
    const entries = history[profile.id] || []
    const cached = saved[profile.id]
    const recent = entries.length ? entries[entries.length-1] : null
    return recent && (!cached || recent.checked_at >= cached.checked_at) ? recent : cached || null
}
function best(profiles, saved, history, now) {
    const eligible = profiles.filter(p => {
        const sample = latest(p,saved,history)
        return sample && sample.success === true && Number.isFinite(sample.latency_ms)
            && sample.latency_ms >= 0 && Number.isFinite(sample.checked_at)
            && now >= sample.checked_at && now-sample.checked_at <= 300
    })
    eligible.sort((a,b) => latest(a,saved,history).latency_ms-latest(b,saved,history).latency_ms || a.id.localeCompare(b.id))
    return eligible[0] || null
}
function state(status,busy,operation,error) {
    if (busy) {
        if (["tun-off","desktop-off"].includes(operation)) return "disconnecting"
        if (["tun-save","tun-on","desktop-on"].includes(operation)) return "connecting"
        if (operation === "tun-setup") return "setup"
    }
    if (status.known !== true) return "unknown"
    if (status.active && status.interfaceUp) return "active"
    if (error || status.serviceActive || status.interfaceUp || status.serviceState === "failed") return "failed"
    if (status.serviceState === "standby" || status.serviceState === "ready_pending_tun") return "standby"
    if (!status.installed || status.updateRequired) return "missing"
    return "inactive"
}
