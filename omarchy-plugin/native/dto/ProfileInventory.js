.pragma library
const protocols={native:["socks5","http","https"],openssh:["ssh"],"sing-box":["vmess","vless","trojan","shadowsocks"],xray:["vmess","vless","trojan","shadowsocks"]}
function decode(raw,exitCode,exitStatus,after){
    if(exitStatus!==0||typeof raw!=="string"||raw.length>65536)return {error:"PROFILE_PROCESS_FAILED"}
    let e
    try{e=JSON.parse(raw)}catch(_){return {error:"INVALID_RESPONSE"}}
    if(e?.schema_version!==1)return {error:"INVALID_RESPONSE"}
    if(exitCode!==0||e.ok!==true){
        const code=e?.error?.code
        return {error:typeof code==="string"&&/^[A-Z_]{1,64}$/.test(code)?code:"PROFILE_REQUEST_FAILED"}
    }
    const p=e.data
    if(!p||Object.keys(p).length!==2||!Array.isArray(p.profiles)||p.profiles.length>25)return {error:"INVALID_RESPONSE"}
    let last=after??""
    for(const row of p.profiles){
        if(!row||Object.keys(row).length!==8||typeof row.id!=="string"||!(/^[0-9a-f]{32}$/.test(row.id))||row.id<=last
            ||!Number.isSafeInteger(row.revision)||row.revision<1||typeof row.label!=="string"||!row.label.trim()||row.label.length>160||/[\x00-\x1f\x7f-\x9f]/.test(row.label)
            ||!Object.prototype.hasOwnProperty.call(protocols,row.engine)||!protocols[row.engine].includes(row.protocol)
            ||!["tcp","websocket","grpc"].includes(row.transport)||!["none","tls","reality"].includes(row.security)
            ||typeof row.has_credential!=="boolean")return {error:"INVALID_RESPONSE"}
        last=row.id
    }
    if(p.next_after!==null&&(p.profiles.length!==25||p.next_after!==last))return {error:"INVALID_RESPONSE"}
    return {profiles:p.profiles,next_after:p.next_after,error:""}
}
