.pragma library
const MAX_SOURCE_BYTES=1024*1024
const MAX_RESPONSE_CHARS=256*1024
function sourceWithinLimit(source){
    if(typeof source!=="string"||!source.trim())return false
    try{return encodeURIComponent(source).replace(/%[0-9A-F]{2}/gi,"x").length<=MAX_SOURCE_BYTES}catch(_){return false}
}
function code(value){return typeof value==="string"&&/^[A-Z_]{1,64}$/.test(value)}
function text(value,max){return typeof value==="string"&&value.length>0&&value.length<=max&&!/[\x00-\x1f\x7f-\x9f]/.test(value)}
function envelope(raw,exitCode,exitStatus){
    if(exitStatus!==0||typeof raw!=="string"||raw.length>MAX_RESPONSE_CHARS)return {error:"SUBSCRIPTION_PROCESS_FAILED"}
    let response
    try{response=JSON.parse(raw)}catch(_){return {error:"INVALID_RESPONSE"}}
    if(!response||response.schema_version!==1||typeof response.ok!=="boolean")return {error:"INVALID_RESPONSE"}
    if(exitCode!==0||response.ok!==true){
        const errorCode=response.error?.code
        return {error:code(errorCode)?errorCode:"SUBSCRIPTION_REQUEST_FAILED"}
    }
    if(response.error!==null||!Object.prototype.hasOwnProperty.call(response,"data"))return {error:"INVALID_RESPONSE"}
    return {data:response.data,error:""}
}
function decodePreview(raw,exitCode,exitStatus){
    const result=envelope(raw,exitCode,exitStatus)
    if(result.error)return result
    const preview=result.data
    if(!preview||Object.keys(preview).length!==6||preview.schema_version!==1||preview.writes_performed!==false||preview.runtime_ready!==false||
        !Number.isSafeInteger(preview.existing_profiles)||preview.existing_profiles<0||!Array.isArray(preview.rows)||preview.rows.length<1||preview.rows.length>250||
        typeof preview.review_token!=="string"||!/^[0-9a-f]{64}$/.test(preview.review_token))return {error:"INVALID_RESPONSE"}
    for(let index=0;index<preview.rows.length;index++){
        const row=preview.rows[index]
        if(!row||Object.keys(row).length!==8||row.index!==index||!text(row.label,160)||row.protocol!=="vless"||!text(row.host,253)||
            !Number.isInteger(row.port)||row.port<1||row.port>65535||typeof row.vless_encryption!=="boolean"||
            !["sing-box","xray"].includes(row.engine)||row.vless_encryption!==(row.engine==="xray")||!["added","repeated"].includes(row.state))return {error:"INVALID_RESPONSE"}
    }
    return {data:preview,error:""}
}
function canApply(preview){return !!preview&&preview.rows.some(row=>row.state==="added")}
function decodeReceipt(raw,exitCode,exitStatus,preview){
    const result=envelope(raw,exitCode,exitStatus)
    if(result.error)return result
    const receipt=result.data
    const added=preview?.rows?.filter(row=>row.state==="added")??[]
    const repeated=preview?.rows?.filter(row=>row.state==="repeated")??[]
    if(!receipt||Object.keys(receipt).length!==4||receipt.schema_version!==1||receipt.runtime_ready!==false||
        !Array.isArray(receipt.imported)||receipt.imported.length!==added.length||receipt.skipped_repeated!==repeated.length)return {error:"INVALID_RESPONSE"}
    const ids=new Set()
    for(let index=0;index<added.length;index++){
        const item=receipt.imported[index]
        if(!item||Object.keys(item).length!==3||item.index!==added[index].index||item.revision!==1||
            typeof item.id!=="string"||!/^[0-9a-f]{32}$/.test(item.id)||ids.has(item.id))return {error:"INVALID_RESPONSE"}
        ids.add(item.id)
    }
    return {data:receipt,error:""}
}
