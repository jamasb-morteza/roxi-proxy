.pragma library
function id(v){return typeof v==="string"&&/^[a-zA-Z0-9._+:/-]{1,512}$/.test(v)&&!v.includes("..")&&!v.startsWith("/")}
function profileId(v){return typeof v==="string"&&/^[0-9a-f]{32}$/.test(v)}
function integer(v,min,max){return Number.isSafeInteger(v)&&v>=min&&v<=max}
function code(v){return typeof v==="string"&&/^[A-Z_]{1,64}$/.test(v)}
function label(v,max){return typeof v==="string"&&!!v.trim()&&v.length<=max&&!/[\x00-\x1f\x7f-\x9f]/.test(v)}
function host(v){
    return typeof v==="string"&&v.length<=253&&v.replace(/\.$/,"").split(".").every(p=>/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(p))
}
function request(v){
    return v&&id(v.application_id)&&integer(v.application_revision,1,Number.MAX_SAFE_INTEGER)&&profileId(v.profile_id)&&integer(v.profile_revision,1,Number.MAX_SAFE_INTEGER)&&label(v.profile_label,160)&&["http","https","socks5"].includes(v.protocol)&&host(v.host)&&integer(v.port,1,65535)&&integer(v.timeout_ms,100,30000)&&typeof v.alternative==="boolean"
}
function policy(p){
    return p&&Object.keys(p).length===4&&["direct","automatic","application_proxy","network_proxy","whole_device"].includes(p.mode)&&["auto","standard","electron"].includes(p.compatibility)&&(p.mode==="direct"?p.profile_id===null&&p.profile_revision===null:profileId(p.profile_id)&&integer(p.profile_revision,1,Number.MAX_SAFE_INTEGER))
}
function review(v,r,tagged){
    if(!request(r)||!v||Object.keys(v).length!==(tagged?17:16)||tagged&&v.kind!=="preflight_review"||v.schema_version!==1||v.application_id!==r.application_id||v.application_revision!==r.application_revision||v.profile_id!==r.profile_id||v.profile_revision!==r.profile_revision||v.profile_label!==r.profile_label||v.destination!==r.host+":"+r.port||v.timeout_ms!==r.timeout_ms||v.selection!==(r.alternative?"explicit_alternative":"effective_policy")||typeof v.review_token!=="string"||!/^[0-9a-f]{64}$/.test(v.review_token)||v.execution_authorized!==false||v.direct_fallback!==false)return false
    if(v.group_id===null?v.group_revision!==null:!profileId(v.group_id)||!integer(v.group_revision,1,Number.MAX_SAFE_INTEGER))return false
    if(v.effective_source===null){if(v.effective_policy!==null||!r.alternative)return false}
    else if(!["application","group"].includes(v.effective_source)||v.effective_source==="group"&&v.group_id===null||!policy(v.effective_policy))return false
    if(!r.alternative&&(!["automatic","application_proxy"].includes(v.effective_policy.mode)||v.effective_policy.profile_id!==r.profile_id||v.effective_policy.profile_revision!==r.profile_revision))return false
    return true
}
function page(v,after){
    if(!v||v.kind!=="preflight_apps"||Object.keys(v).length!==3||!Array.isArray(v.apps)||v.apps.length>25)return false
    let last=after??""
    for(const a of v.apps){
        if(!a||Object.keys(a).length!==3||!id(a.id)||a.id<=last||!integer(a.revision,1,Number.MAX_SAFE_INTEGER)||!label(a.label,512))return false
        last=a.id
    }
    return v.next_after===null||v.apps.length===25&&v.next_after===last
}
function observation(v,r){
    return v&&Object.keys(v).length===9&&v.profile_id===r.profile_id&&v.revision===r.profile_revision&&v.protocol===r.protocol&&v.destination===r.host+":"+r.port&&integer(v.status,100,599)&&integer(v.latency_ms,0,30000)&&integer(v.checked_at_ms,0,Number.MAX_SAFE_INTEGER)&&v.route_verified===true&&v.response_success===(v.status>=200&&v.status<300)
}
function sameReview(a,b){
    if(!a||!b)return false
    return Object.keys(a).length===Object.keys(b).length&&Object.keys(a).every(k=>JSON.stringify(a[k])===JSON.stringify(b[k]))
}
function decode(raw,exitCode,exitStatus,op,r,expected){
    const bad={error:"INVALID_RESPONSE"}
    if(exitStatus!==0||typeof raw!=="string"||raw.length>65536)return {error:"PREFLIGHT_PROCESS_FAILED"}
    let e
    try{e=JSON.parse(raw)}catch(_){return bad}
    if(e?.schema_version!==1)return bad
    if(exitCode!==0||e.ok!==true)return {error:code(e?.error?.code)?e.error.code:"PREFLIGHT_REQUEST_FAILED"}
    const d=e.data
    if(op==="preflight-apps")return page(d,r)?{data:d,error:""}:bad
    if(op==="preview-preflight"){
        if(!review(d,r,true))return bad
        const value=JSON.parse(JSON.stringify(d));delete value.kind
        return {data:value,error:""}
    }
    if(op!=="preflight"||!d||Object.keys(d).length!==8||!review(d.review,r,false)||!sameReview(d.review,expected)||d.route_scope!=="selected_profile_https_diagnostic"||d.execution_authorized!==false||d.direct_fallback!==false)return bad
    if(d.state==="invalidated"){
        if(d.policy_current!==false||d.error_code!=="PREFLIGHT_CONTEXT_CHANGED"||d.observation!==null)return bad
    }else if(d.state==="probe_passed"){
        if(d.policy_current!==true||d.error_code!==null||!observation(d.observation,r)||!d.observation.response_success)return bad
    }else if(d.state==="probe_failed"){
        if(d.policy_current!==true||!code(d.error_code)||d.observation!==null&&(!observation(d.observation,r)||d.observation.response_success||d.error_code!=="PROBE_HTTP_STATUS_FAILED"))return bad
    }else return bad
    return {data:d,error:""}
}
