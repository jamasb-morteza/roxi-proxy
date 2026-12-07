.pragma library
const fields=["label","engine","protocol","host","port","transport","security"]
function bounded(raw){
    if(typeof raw!=="string"||!raw.length||raw.length>65536)return null
    try{
        if(encodeURIComponent(raw).replace(/%[0-9A-F]{2}/g,"x").length>65536)return null
        const batch=JSON.parse(raw)
        if(!batch||Object.keys(batch).length!==2||batch.schema_version!==1||!Array.isArray(batch.profiles)||!batch.profiles.length||batch.profiles.length>128)return null
        for(const row of batch.profiles){
            if(!row||Object.keys(row).length!==fields.length||!fields.every(key=>Object.prototype.hasOwnProperty.call(row,key)))return null
            if(!Number.isInteger(row.port)||row.port<0||row.port>65535||!fields.filter(k=>k!=="port").every(k=>typeof row[k]==="string"))return null
        }
        // Preserve the exact reviewed bytes. Rust validates strict JSON again.
        return raw
    }catch(_){return null}
}
function envelope(raw,code,status){
    if(status!==0||typeof raw!=="string"||raw.length>65536)return {error:"IMPORT_PROCESS_FAILED"}
    let e
    try{e=JSON.parse(raw)}catch(_){return {error:"INVALID_RESPONSE"}}
    if(e?.schema_version!==1)return {error:"INVALID_RESPONSE"}
    if(code!==0||e.ok!==true){
        const c=e?.error?.code
        return {error:typeof c==="string"&&/^[A-Z_]{1,64}$/.test(c)?c:"IMPORT_REQUEST_FAILED"}
    }
    return {data:e.data,error:""}
}
function decodePreview(raw,code,status,count){
    const e=envelope(raw,code,status)
    if(e.error)return e
    const p=e.data
    if(!p||Object.keys(p).length!==7||p.schema_version!==1||p.writes_performed!==false||p.runtime_ready!==false||
        typeof p.storage_initialized!=="boolean"||!Number.isInteger(p.existing_profiles)||p.existing_profiles<0||p.existing_profiles>10000||
        !Array.isArray(p.rows)||p.rows.length!==count)return {error:"INVALID_RESPONSE"}
    if(p.storage_initialized?!(typeof p.review_token==="string"&&/^[0-9a-f]{64}$/.test(p.review_token)):p.review_token!==null||p.existing_profiles!==0)return {error:"INVALID_RESPONSE"}
    for(let i=0;i<count;i++){
        const r=p.rows[i]
        if(!r||Object.keys(r).length!==5||r.index!==i||!Number.isInteger(r.existing_matches)||r.existing_matches<0||r.existing_matches>p.existing_profiles)return {error:"INVALID_RESPONSE"}
        if(r.state==="invalid"){
            if(r.existing_matches!==0||r.repeated_from!==null||typeof r.error_code!=="string"||!/^[A-Z_]{1,64}$/.test(r.error_code))return {error:"INVALID_RESPONSE"}
        }else{
            if(r.error_code!==null)return {error:"INVALID_RESPONSE"}
            if(r.state==="new_metadata"){if(r.existing_matches||r.repeated_from!==null)return {error:"INVALID_RESPONSE"}}
            else if(r.state==="similar_metadata"){if(!r.existing_matches||r.repeated_from!==null)return {error:"INVALID_RESPONSE"}}
            else if(r.state==="repeated_metadata"){
                if(!Number.isInteger(r.repeated_from)||r.repeated_from<0||r.repeated_from>=i||!["new_metadata","similar_metadata"].includes(p.rows[r.repeated_from].state)||p.rows[r.repeated_from].existing_matches!==r.existing_matches)return {error:"INVALID_RESPONSE"}
            }else return {error:"INVALID_RESPONSE"}
        }
    }
    return {data:p,error:""}
}
function canApply(p){
    return !!p&&p.storage_initialized&&!!p.review_token&&!p.rows.some(r=>r.state==="invalid")&&p.rows.some(r=>r.state==="new_metadata")
}
function decodeReceipt(raw,code,status,preview){
    const e=envelope(raw,code,status)
    if(e.error)return e
    const p=e.data
    const expected=preview.rows.filter(r=>r.state==="new_metadata")
    if(!p||Object.keys(p).length!==5||p.schema_version!==1||p.runtime_ready!==false||!Array.isArray(p.inserted)||p.inserted.length!==expected.length||
        p.skipped_similar!==preview.rows.filter(r=>r.state==="similar_metadata").length||p.skipped_repeated!==preview.rows.filter(r=>r.state==="repeated_metadata").length)return {error:"INVALID_RESPONSE"}
    const ids=new Set()
    for(let i=0;i<expected.length;i++){
        const r=p.inserted[i]
        if(!r||Object.keys(r).length!==3||r.index!==expected[i].index||r.revision!==1||typeof r.id!=="string"||!/^[0-9a-f]{32}$/.test(r.id)||ids.has(r.id))return {error:"INVALID_RESPONSE"}
        ids.add(r.id)
    }
    return {data:p,error:""}
}
