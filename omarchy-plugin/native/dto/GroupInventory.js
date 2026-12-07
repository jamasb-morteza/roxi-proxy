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
            !Number.isSafeInteger(g.revision)||g.revision<1||!validLabel(g.label)||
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

function validLabel(s){
    if(typeof s!=="string"||!s.trim()||s.length>160||/[\x00-\x1f\x7f-\x9f]/.test(s))return false
    try{return encodeURIComponent(s).replace(/%[0-9A-F]{2}/g,"x").length<=160}catch(_){return false}
}
function validMembers(m){
    return Array.isArray(m)&&m.length<=128&&m.every(validId)&&new Set(m).size===m.length
}
function validMutation(op,r){
    if(!r||!["create","rename","replace-members","delete"].includes(op))return false
    if(op!=="create"&&(!validId(r.id)||!Number.isSafeInteger(r.revision)||r.revision<1||r.revision>=Number.MAX_SAFE_INTEGER))return false
    if(op==="create"||op==="rename")return validLabel(r.label)
    if(op==="replace-members")return validMembers(r.members)
    return true
}
function decodeMutation(raw,code,status,op,r){
    if(status!==0||typeof raw!=="string"||raw.length>65536)return {error:"GROUP_PROCESS_FAILED"}
    let e
    try{e=JSON.parse(raw)}catch(_){return {error:"INVALID_RESPONSE"}}
    if(e?.schema_version!==1)return {error:"INVALID_RESPONSE"}
    if(code!==0||e.ok!==true){
        const c=e?.error?.code
        return {error:typeof c==="string"&&/^[A-Z_]{1,64}$/.test(c)?c:"GROUP_REQUEST_FAILED"}
    }
    const g=e.data
    if(op==="delete"){
        if(g&&Object.keys(g).length===3&&g.id===r.id&&g.revision===r.revision&&g.state==="deleted")return {error:""}
        return {error:"INVALID_RESPONSE"}
    }
    const validated=decode(JSON.stringify({schema_version:1,ok:true,data:{groups:[g],next_after:null}}),0,0,null)
    if(validated.error)return validated
    if(op==="create"){
        if(g.revision!==1||g.label!==r.label||g.members.length)return {error:"INVALID_RESPONSE"}
    }else{
        if(g.id!==r.id||g.revision!==r.revision+1)return {error:"INVALID_RESPONSE"}
        if(op==="rename"&&g.label!==r.label)return {error:"INVALID_RESPONSE"}
        if(op==="replace-members"&&JSON.stringify(g.members)!==JSON.stringify(r.members.slice().sort()))return {error:"INVALID_RESPONSE"}
    }
    return {error:""}
}
