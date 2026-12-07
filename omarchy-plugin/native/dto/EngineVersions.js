.pragma library
.import "EngineCatalog.js" as Catalog
.import "EngineTransfer.js" as Transfer
.import "InstallerDiagnostics.js" as Diagnostics
const operations=["install","select","unselect","repair","uninstall"]
const phases=["downloading","verifying","installing","installed","applying_maintenance"]
function historyValid(h,id) {
    if(!h||h.schema_version!==1||!Array.isArray(h.records)||h.records.length>8)return false
    let last=0
    for(const r of h.records){
        if(!r||!Number.isSafeInteger(r.id)||r.id<=last||!operations.includes(r.kind)||!Catalog.version(r.version)
            ||!Number.isSafeInteger(r.started_at_ms)||r.started_at_ms<0||!Number.isSafeInteger(r.updated_at_ms)||r.updated_at_ms<r.started_at_ms||r.updated_at_ms>253402300799999
            ||!["unfinished","succeeded","failed"].includes(r.outcome)
            ||!Array.isArray(r.phases)||r.phases.length>16
            ||!(r.transfer===null||r.kind==="install"&&Transfer.valid(r.transfer,id))
            ||(r.outcome==="failed"?!Diagnostics.validHistoryError(r.error_code):r.error_code!==null))return false
        let time=r.started_at_ms
        for(const p of r.phases){
            if(!p||!phases.includes(p.stage)||!Number.isSafeInteger(p.at_ms)||p.at_ms<time||p.at_ms>r.updated_at_ms)return false
            time=p.at_ms
        }
        last=r.id
    }
    return true
}
function decode(text,exitCode,exitStatus,id){
    if(exitStatus!==0||text.length>65536)return {error:"BOOTSTRAP_PROCESS_FAILED"}
    let e
    try{e=JSON.parse(text)}catch(_){return {error:"INVALID_RESPONSE"}}
    if(exitCode!==0||e?.ok!==true)return {error:Catalog.code(e?.error?.code)?e.error.code:"BOOTSTRAP_FAILED"}
    const d=e.data
    if(!d||d.schema_version!==1||d.engine!==id||!(d.selected===null||Catalog.version(d.selected))
        ||!Array.isArray(d.entries)||d.entries.length>32||!Number.isSafeInteger(d.unknown_entries)||d.unknown_entries<0||d.entries.length+d.unknown_entries>32)return {error:"INVALID_RESPONSE"}
    const seen=new Set()
    for(const v of d.entries){
        if(!v||!Catalog.version(v.version)||seen.has(v.version)||typeof v.verified!=="boolean"
            ||(v.verified?!(Number.isSafeInteger(v.verified_size)&&v.verified_size>0&&v.verified_size<=134217728&&v.detail===null):!(v.verified_size===null&&Catalog.code(v.detail))))return {error:"INVALID_RESPONSE"}
        seen.add(v.version)
    }
    return {engine:id,selected:d.selected,entries:d.entries,unknown_entries:d.unknown_entries,history:historyValid(d.operation_history,id)?d.operation_history:null}
}
function mutationError(text,exitCode,exitStatus,id,version,operation){
    if(exitStatus!==0||text.length>65536)return "BOOTSTRAP_PROCESS_FAILED"
    let e
    try{e=JSON.parse(text)}catch(_){return "INVALID_RESPONSE"}
    if(exitCode!==0||e?.ok!==true)return Catalog.code(e?.error?.code)?e.error.code:"BOOTSTRAP_FAILED"
    const states={select:"selected",unselect:"unselected",uninstall:"uninstalled",repair:"repaired"}
    return e.data?.engine===id&&e.data.version===version&&e.data.state===states[operation]&&e.data.process_started===false&&typeof e.data.preserved_quarantine==="boolean"?"":"INVALID_RESPONSE"
}
function entries(r){
    if(!r)return []
    let result=r.phases.map(p=>({time:new Date(p.at_ms).toISOString(),severity:"info",code:p.stage}))
    if(r.outcome!=="unfinished")result.push({time:new Date(r.updated_at_ms).toISOString(),severity:r.outcome==="failed"?"error":"success",code:r.error_code||"COMMAND_SUCCEEDED"})
    return result
}
