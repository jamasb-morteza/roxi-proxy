.pragma library
function validId(id){return typeof id==="string"&&/^[0-9a-f]{32}$/.test(id)}
function decode(raw,code,status,after){
    if(status!==0||typeof raw!=="string"||raw.length>65536)return {error:"GROUP_PROCESS_FAILED"}
    let e
    try{e=JSON.parse(raw)}catch(_){return {error:"INVALID_RESPONSE"}}
    if(e?.schema_version!==1)return {error:"INVALID_RESPONSE"}
    if(code!==0||e.ok!==true){
        const c=e?.error?.code
        return {error:typeof c==="string"&&/^[A-Z_]{1,64}$/.test(c)?c:"GROUP_REQUEST_FAILED"}
    }
    const p=e.data
    if(!p||Object.keys(p).length!==2||!Array.isArray(p.groups)||p.groups.length>10)return {error:"INVALID_RESPONSE"}
    let last=after??""
    for(const g of p.groups){
        if(!g||Object.keys(g).length!==4||!validId(g.id)||g.id<=last||
            !Number.isSafeInteger(g.revision)||g.revision<1||typeof g.label!=="string"||!g.label.trim()||
            g.label.length>160||/[\x00-\x1f\x7f-\x9f]/.test(g.label)||
            !Array.isArray(g.members)||g.members.length>128)return {error:"INVALID_RESPONSE"}
        let member=""
        for(const m of g.members){
            if(!validId(m)||m<=member)return {error:"INVALID_RESPONSE"}
            member=m
        }
        last=g.id
    }
    if(p.next_after!==null&&(p.groups.length!==10||p.next_after!==last))return {error:"INVALID_RESPONSE"}
    return {groups:p.groups,next_after:p.next_after,error:""}
}
