.pragma library

const ids = ["native","openssh","sing-box","xray","mihomo","hysteria2","tuic","wireguard","openvpn"]
const protocols = ["socks5","http","https","ssh","vmess","vless","trojan","shadowsocks","hysteria2","tuic","wireguard","openvpn"]
const states = ["native_planned","not_detected","candidate_detected","os_tool_detected"]
function token(value,max) { return typeof value === "string" && value.length > 0 && value.length <= max && /^[A-Za-z0-9._+@:\-~]+$/.test(value) }
function version(value) { return typeof value === "string" && value.length<=80 && /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?$/.test(value) }
function code(value) { return typeof value === "string" && /^[A-Z][A-Z0-9_]{0,79}$/.test(value) }
function reportValid(p,id) {
    return p && ["sing-box","xray"].includes(id) && p.engine===id && version(p.version)
        && ["not_installed","available_verified","available_online","installed_verified","already_installed"].includes(p.state)
        && p.runnable===false && p.process_started===false
        && (["not_installed","available_online"].includes(p.state) ? p.verified_size===null : Number.isSafeInteger(p.verified_size)&&p.verified_size>0&&p.verified_size<=134217728)
}
function decode(text,exitCode,exitStatus) {
    if (exitStatus!==0 || text.length>65536) return {error:"BOOTSTRAP_PROCESS_FAILED"}
    let e
    try { e=JSON.parse(text) } catch (_) {return {error:"INVALID_RESPONSE"}}
    if (exitCode!==0 || e?.ok!==true)
        return {error:code(e?.error?.code)?e.error.code:"BOOTSTRAP_FAILED"}
    const data=e.data
    if (!data || data.schema_version!==1 || !Array.isArray(data.engines) || data.engines.length!==9) return {error:"INVALID_RESPONSE"}
    const seen=new Set()
    for (const t of data.engines) {
        if (!t || !ids.includes(t.id) || seen.has(t.id) || typeof t.name!=="string" || t.name.length===0 || t.name.length>80 || /[\x00-\x1f\x7f]/.test(t.name)
            || !["native","executable","os_capability"].includes(t.delivery)
            || !["baseline","deferred"].includes(t.priority) || !states.includes(t.discovery)
            || !Array.isArray(t.protocols) || t.protocols.length>12 || !t.protocols.every(p=>protocols.includes(p))
            || !Number.isSafeInteger(t.candidate_count) || t.candidate_count<0 || t.candidate_count>8
            || !(t.package===null || token(t.package,200))
            || !(t.package_version===null || token(t.package_version,128))
            || !(t.detail===null || code(t.detail))
            || !(t.plan===null || (reportValid(t.plan,t.id) && t.detail===null && t.priority==="baseline"))
            || (t.id==="native" && (t.delivery!=="native" || t.discovery!=="native_planned" || t.candidate_count!==0))
            || (["candidate_detected","os_tool_detected"].includes(t.discovery)!==(t.candidate_count>0)))
            return {error:"INVALID_RESPONSE"}
        seen.add(t.id)
    }
    return {engines:data.engines}
}
function decodeInstall(text,exitCode,exitStatus,id,target) {
    if (exitStatus!==0 || text.length>65536) return "BOOTSTRAP_PROCESS_FAILED"
    let e
    try {e=JSON.parse(text)} catch (_) {return "INVALID_RESPONSE"}
    if (exitCode!==0 || e?.ok!==true) return code(e?.error?.code)?e.error.code:"BOOTSTRAP_FAILED"
    return reportValid(e.data,id) && e.data.version===target && ["installed_verified","already_installed"].includes(e.data.state) ? "" : "INVALID_RESPONSE"
}
function stage(previous,line) {
    if (line.length>128) return previous
    let e
    try {e=JSON.parse(line)} catch (_) {return previous}
    const next=previous[0]==="downloading"?["downloading","verifying","installing","installed"]:previous.length===0&&e?.engine_stage==="downloading"?["downloading"]:["verifying","installing","installed"]
    return e && Object.keys(e).length===1 && previous.length<next.length && e.engine_stage===next[previous.length] ? previous.concat(e.engine_stage) : previous
}
