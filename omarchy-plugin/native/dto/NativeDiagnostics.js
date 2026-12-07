.pragma library
.import "Connections.js" as Identity

function validTarget(t){
    return !!t&&Object.keys(t).length===2&&typeof t.host==="string"&&/^[a-zA-Z0-9.:-]{1,253}$/.test(t.host)&&!t.host.startsWith("-")&&Number.isSafeInteger(t.port)&&t.port>=1&&t.port<=65535
}
function validInputTarget(t){
    // UI accepts hostname or IPv4. IPv6 remains available in the typed CLI.
    if(!validTarget(t)||t.host.includes(":"))return false
    return t.host.replace(/\.$/,"").split(".").every(p=>/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(p))
}
function validStart(v){
    return !!v&&typeof v.instance_id==="string"&&/^[0-9a-f]{32}$/.test(v.instance_id)&&typeof v.profile_id==="string"&&/^[0-9a-f]{32}$/.test(v.profile_id)&&Number.isSafeInteger(v.revision)&&v.revision>0&&validInputTarget(v.target)
}
function validInfo(s){
    if(!s||Object.keys(s).length!==13||!Identity.validIdentity(s.identity)||!["socks5","http","https"].includes(s.protocol)||
        typeof s.draining!=="boolean"||typeof s.listener_observed!=="boolean"||s.route_authorized!==false||
        !Number.isSafeInteger(s.active_probes)||s.active_probes<0||!Number.isSafeInteger(s.active_relays)||s.active_relays<0||s.active_probes+s.active_relays>4||
        (s.target!==null&&!validTarget(s.target))||s.listener_observed!==(s.target!==null)||s.draining&&s.listener_observed)return false
    const empty=s.status===null&&s.latency_ms===null&&s.age_ms===null&&s.error_code===null
    if(!s.listener_observed)return s.health==="unchecked"&&empty
    if(["unchecked","checking"].includes(s.health))return empty
    const timing=Number.isSafeInteger(s.latency_ms)&&s.latency_ms>=0&&s.latency_ms<=30000
    const passed=Number.isSafeInteger(s.status)&&s.status>=200&&s.status<300&&timing&&s.error_code===null
    const failedStatus=Number.isSafeInteger(s.status)&&s.status>=300&&s.status<=599&&timing&&s.error_code==="PROBE_HTTP_STATUS_FAILED"
    const failedError=s.status===null&&s.latency_ms===null&&["PROXY_CONNECT_FAILED","PROXY_AUTH_FAILED","PROXY_REJECTED","PROXY_INVALID_RESPONSE","TLS_VERIFICATION_FAILED","ROUTE_TIMEOUT","PROBE_INVALID_RESPONSE","INVALID_PROFILE","UNSUPPORTED_PROVIDER","CREDENTIAL_UNAVAILABLE"].includes(s.error_code)
    if(!Number.isSafeInteger(s.age_ms)||s.age_ms<0)return false
    if(s.health==="expired")return (passed||failedStatus||failedError)&&s.age_ms>=60000
    if(s.health==="passed")return passed&&s.age_ms<60000
    if(s.health==="failed")return (failedStatus||failedError)&&s.age_ms<60000
    return false
}
function decode(raw,code,status,operation,request){
    if(status!==0||typeof raw!=="string"||raw.length>65536)return {error:"DIAGNOSTIC_PROCESS_FAILED"}
    let e
    try{e=JSON.parse(raw)}catch(_){return {error:"INVALID_RESPONSE"}}
    if(e?.schema_version!==1)return {error:"INVALID_RESPONSE"}
    if(code!==0||e.ok!==true){
        const c=e?.error?.code
        return {error:typeof c==="string"&&/^[A-Z_]{1,64}$/.test(c)?c:"DIAGNOSTIC_REQUEST_FAILED"}
    }
    const data=e.data
    if(operation==="list"){
        if(!Array.isArray(data)||data.length>16)return {error:"INVALID_RESPONSE"}
        const ids=new Set(),generations=new Set()
        for(const row of data){
            if(!validInfo(row)||ids.has(row.identity.instance_id)||generations.has(row.identity.incarnation))return {error:"INVALID_RESPONSE"}
            ids.add(row.identity.instance_id);generations.add(row.identity.incarnation)
        }
        return {sessions:data,error:""}
    }
    if(operation==="start"){
        if(!validInfo(data)||!data.listener_observed||data.health!=="unchecked"||
            data.identity.instance_id!==request.instance_id||data.identity.profile_id!==request.profile_id||data.identity.revision!==request.revision||
            data.target.host!==request.target.host||data.target.port!==request.target.port)return {error:"INVALID_RESPONSE"}
        return {accepted:true,error:""}
    }
    if(["probe","stop"].includes(operation)&&data&&Object.keys(data).length===2&&Identity.same(data.identity,request)&&data.state===operation+"_accepted")return {accepted:true,error:""}
    return {error:"INVALID_RESPONSE"}
}
