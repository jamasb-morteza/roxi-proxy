.pragma library
.import "MetadataImport.js" as Import
const fields=["label","engine","protocol","host","port","transport","security"]
function validId(id){return typeof id==="string"&&/^[0-9a-f]{32}$/.test(id)}
function bounded(raw){
    if(typeof raw!=="string"||!raw.length||raw.length>65536)return null
    try{
        if(encodeURIComponent(raw).replace(/%[0-9A-F]{2}/g,"x").length>65536)return null
        const batch=JSON.parse(raw)
        if(!batch||Object.keys(batch).length!==2||batch.schema_version!==1||!Array.isArray(batch.updates)||!batch.updates.length||batch.updates.length>128)return null
        const ids=new Set()
        for(const row of batch.updates){
            if(!row||Object.keys(row).length!==3||!validId(row.id)||ids.has(row.id)||!Number.isSafeInteger(row.expected_revision)||row.expected_revision<1||row.expected_revision>=Number.MAX_SAFE_INTEGER)return null
            ids.add(row.id)
            const spec=row.spec
            if(!spec||Object.keys(spec).length!==fields.length||!fields.every(key=>Object.prototype.hasOwnProperty.call(spec,key)))return null
            if(!Number.isInteger(spec.port)||spec.port<0||spec.port>65535||!fields.filter(k=>k!=="port").every(k=>typeof spec[k]==="string"))return null
        }
        return raw
    }catch(_){return null}
}
function decodePreview(raw,code,status,input){
    const e=Import.envelope(raw,code,status)
    if(e.error)return e
    const p=e.data
    const updates=JSON.parse(input).updates
    if(!p||Object.keys(p).length!==5||p.schema_version!==1||p.writes_performed!==false||p.runtime_ready!==false||
        typeof p.review_token!=="string"||!/^[0-9a-f]{64}$/.test(p.review_token)||!Array.isArray(p.rows)||p.rows.length!==updates.length)return {error:"INVALID_RESPONSE"}
    for(let i=0;i<updates.length;i++){
        const r=p.rows[i], expected=updates[i]
        if(!r||Object.keys(r).length!==6||r.index!==i||r.id!==expected.id||r.revision!==expected.expected_revision||
            !["changed","endpoint_changed","has_credential"].every(k=>typeof r[k]==="boolean")||
            (r.endpoint_changed&&(!r.changed||r.has_credential)))return {error:"INVALID_RESPONSE"}
    }
    return {data:p,error:""}
}
function canApply(p){return !!p&&!!p.review_token&&p.rows.some(r=>r.changed)}
function decodeReceipt(raw,code,status,preview){
    const e=Import.envelope(raw,code,status)
    if(e.error)return e
    const p=e.data,changed=preview.rows.filter(r=>r.changed)
    if(!p||Object.keys(p).length!==4||p.schema_version!==1||p.runtime_ready!==false||!Array.isArray(p.updated)||p.updated.length!==changed.length||
        p.unchanged!==preview.rows.length-changed.length)return {error:"INVALID_RESPONSE"}
    for(let i=0;i<changed.length;i++){
        const r=p.updated[i], expected=changed[i]
        if(!r||Object.keys(r).length!==3||r.index!==expected.index||r.id!==expected.id||r.revision!==expected.revision+1)return {error:"INVALID_RESPONSE"}
    }
    return {data:p,error:""}
}
