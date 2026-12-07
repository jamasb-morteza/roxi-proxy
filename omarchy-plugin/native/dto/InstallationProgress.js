.pragma library

// The second phase is mutually exclusive. Unknown/duplicate/out-of-order events
// are ignored; progress is observational and never authorizes a mutation.
const phases = [
    ["discovering"],
    ["bundled_payload", "downloading"],
    ["verifying"],
    ["installing"],
    ["installed"],
    ["starting_service"],
    ["enabling_service"],
    ["service_ready"]
]

function initial() { return { stages: [], current: "", index: -1 } }

function accept(previous, line) {
    if (typeof line !== "string" || line.length > 512) return previous
    let event
    try { event = JSON.parse(line) } catch (_) { return previous }
    if (!event || typeof event !== "object" || Object.keys(event).length !== 1
        || typeof event.stage !== "string") return previous
    const next = previous.index + 1
    if (next >= phases.length || !phases[next].includes(event.stage)) return previous
    return { stages: previous.stages.concat([event.stage]), current: event.stage, index: next }
}
