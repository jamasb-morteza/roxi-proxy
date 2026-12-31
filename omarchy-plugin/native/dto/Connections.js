.pragma library
const protocols={native:["socks5","http","https"],openssh:["ssh"],"sing-box":["vmess","vless","trojan","shadowsocks"],xray:["vmess","vless","trojan","shadowsocks"]}
function id(v){return typeof v==="string"&&/^[0-9a-f]{32}$/.test(v)}
function validIdentity(v){
    return !!v&&Object.keys(v).length===4&&id(v.instance_id)&&id(v.incarnation)&&id(v.profile_id)&&Number.isSafeInteger(v.revision)&&v.revision>0
}
function same(a,b){
    return validIdentity(a)&&validIdentity(b)&&a.instance_id===b.instance_id&&a.incarnation===b.incarnation&&a.profile_id===b.profile_id&&a.revision===b.revision
}
function decode(raw,code,status,target){
    if(status!==0||typeof raw!=="string"||raw.length>65536)return {error:"CONNECTION_PROCESS_FAILED"}
    let e
    try{e=JSON.parse(raw)}catch(_){return {error:"INVALID_RESPONSE"}}
    if(e?.schema_version!==1)return {error:"INVALID_RESPONSE"}
    if(code!==0||e.ok!==true){
        const c=e?.error?.code
        return {error:typeof c==="string"&&/^[A-Z_]{1,64}$/.test(c)?c:"CONNECTION_REQUEST_FAILED"}
    }
    const d=e.data
    if(target!==null){
        return d&&Object.keys(d).length===2&&d.state==="stop_accepted"&&same(d.identity,target)?{error:"",accepted:true}:{error:"INVALID_RESPONSE"}
    }
    if(!Array.isArray(d)||d.length>16)return {error:"INVALID_RESPONSE"}
    const ids=new Set(),incarnations=new Set()
    for(const c of d){
        if(!c||Object.keys(c).length!==8||!validIdentity(c.identity)||ids.has(c.identity.instance_id)||incarnations.has(c.identity.incarnation)
            ||!Object.prototype.hasOwnProperty.call(protocols,c.engine)||!protocols[c.engine].includes(c.protocol)
            ||typeof c.version!=="string"||!(/^[a-zA-Z0-9.+-]{1,80}$/.test(c.version))
            ||!["starting","endpoint_verified","restart_waiting","failed","stopping"].includes(c.phase)
            ||c.listener_observed!==(c.phase==="endpoint_verified")||c.route_verified!==false
            ||!Number.isSafeInteger(c.restarts)||c.restarts<0||c.restarts>3)return {error:"INVALID_RESPONSE"}
        ids.add(c.identity.instance_id);incarnations.add(c.identity.incarnation)
    }
    return {connections:d,error:""}
}
