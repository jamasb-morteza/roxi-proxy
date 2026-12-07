.pragma library

const files = ["release.json","release.sig","roxiproxy","roxiproxy-daemon"]
const limits = [65536,128,67108864,67108864]

function valid(t) {
    if (!t || Object.keys(t).length !== 6) return false
    const index = files.indexOf(t.file)
    if (index < 0 || !Number.isSafeInteger(t.received) || t.received < 0 || t.received > limits[index]
        || !(t.total === null || (Number.isSafeInteger(t.total) && t.total > 0 && t.total <= limits[index] && t.received <= t.total))
        || !(t.bytes_per_second === null || (Number.isSafeInteger(t.bytes_per_second) && t.bytes_per_second > 0 && t.bytes_per_second <= 1000000000))
        || typeof t.complete !== "boolean" || (t.complete && (t.received === 0 || (t.total !== null && t.received !== t.total))))
        return false
    return t.eta_seconds === null || (Number.isSafeInteger(t.eta_seconds) && t.total !== null
        && t.bytes_per_second !== null && t.eta_seconds === Math.ceil((t.total-t.received)/t.bytes_per_second))
}

function accept(previous, line) {
    if (typeof line !== "string" || line.length > 512) return previous
    let event
    try { event = JSON.parse(line) } catch (_) { return previous }
    if (!event || Object.keys(event).length !== 1 || !valid(event.transfer)) return previous
    const t = event.transfer
    if (!previous) return t.file === files[0] && t.received === 0 && !t.complete ? t : previous
    if (previous.file === t.file)
        return !previous.complete && t.total === previous.total && t.received >= previous.received ? t : previous
    return previous.complete && files.indexOf(t.file) === files.indexOf(previous.file)+1 && t.received === 0 && !t.complete ? t : previous
}

function formatBytes(bytes) {
    if (bytes >= 1048576) return (bytes/1048576).toFixed(1) + " MiB"
    if (bytes >= 1024) return (bytes/1024).toFixed(1) + " KiB"
    return bytes + " B"
}
function fileIndex(file) { return files.indexOf(file)+1 }
