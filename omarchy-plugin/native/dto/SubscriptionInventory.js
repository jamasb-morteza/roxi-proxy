.pragma library
.import "GroupInventory.js" as Group
function positive(n){return Number.isSafeInteger(n)&&n>0}
function nonnegative(n){return Number.isSafeInteger(n)&&n>=0}
function code(s){return typeof s==="string"&&/^[A-Z_]{1,64}$/.test(s)}
function decode(raw,exit,status,op,id,cursor){
    const bad={error:"INVALID_RESPONSE"}
    if(status!==0||typeof raw!=="string"||raw.length>320000)return {error:"SUBSCRIPTION_PROCESS_FAILED"}
    let e
    try{e=JSON.parse(raw)}catch(_){return bad}
    if(e?.schema_version!==1)return bad
    if(exit!==0||e.ok!==true)return {error:code(e?.error?.code)?e.error.code:"SUBSCRIPTION_REQUEST_FAILED"}
    const p=e.data
    if(op==="list"){
        if(!p||Object.keys(p).length!==2||!Array.isArray(p.subscriptions)||p.subscriptions.length>5)return bad
        let last=cursor??""
        for(const s of p.subscriptions){
            if(!s||Object.keys(s).length!==5||!Group.validId(s.id)||s.id<=last||!positive(s.revision)||!Group.validLabel(s.label)||s.source_kind!=="manual_metadata"||!Array.isArray(s.references)||s.references.length>256)return bad
            let key=""
            const ids=new Set()
            for(const r of s.references){
                if(!r||Object.keys(r).length!==2||typeof r.source_key!=="string"||!/^[A-Za-z0-9._-]{1,128}$/.test(r.source_key)||r.source_key<=key||!Group.validId(r.profile_id)||ids.has(r.profile_id))return bad
                ids.add(r.profile_id);key=r.source_key
            }
            last=s.id
        }
        if(p.next_after!==null&&(p.subscriptions.length!==5||p.next_after!==last))return bad
    }else if(op==="history"){
        if(!p||Object.keys(p).length!==5||p.subscription_id!==id||!Array.isArray(p.attempts)||p.attempts.length>10)return bad
        if(![p.last_success_at_ms,p.last_failure_at_ms].every(x=>x===null||nonnegative(x)))return bad
        let last=cursor??Infinity
        for(const a of p.attempts){
            if(!a||Object.keys(a).length!==10||!positive(a.sequence)||a.sequence>=last||!positive(a.requested_revision)||!nonnegative(a.completed_at_ms)||!nonnegative(a.duration_ms)||![a.added,a.updated,a.unchanged,a.detached].every(x=>nonnegative(x)&&x<=256))return bad
            if(a.error_code===null){
                if(!positive(a.committed_revision)||a.committed_revision<a.requested_revision||p.last_success_at_ms===null)return bad
            }else if(!code(a.error_code)||a.committed_revision!==null||a.added+a.updated+a.unchanged+a.detached!==0||p.last_failure_at_ms===null)return bad
            last=a.sequence
        }
        if(p.next_before!==null&&(p.attempts.length!==10||p.next_before!==last))return bad
    }else return bad
    return {data:p,error:""}
}
