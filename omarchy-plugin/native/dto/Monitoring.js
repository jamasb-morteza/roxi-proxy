.pragma library
.import "Connections.js" as Identity
.import "NativeDiagnostics.js" as Diagnostic
function code(v){return typeof v==="string"&&/^[A-Z_]{1,64}$/.test(v)}
function integer(v,min,max){return Number.isSafeInteger(v)&&v>=min&&v<=max}
function phase(v){return v===null||["unchecked","checking","passed","failed","expired"].includes(v)}
function validStatus(d){
    if(!d||Object.keys(d).length!==5||!Identity.id(d.epoch)||!Array.isArray(d.sessions)||d.sessions.length>16||!Array.isArray(d.policies)||d.policies.length>16||!Array.isArray(d.events)||d.events.length>64||!integer(d.latest_sequence,0,Number.MAX_SAFE_INTEGER))return false
    const ids=new Set(),incarnations=new Set()
    for(const s of d.sessions){
        if(!Diagnostic.validInfo(s)||ids.has(s.identity.instance_id)||incarnations.has(s.identity.incarnation))return false
        ids.add(s.identity.instance_id);incarnations.add(s.identity.incarnation)
    }
    const policies=new Set()
    for(const p of d.policies){
        if(!p||Object.keys(p).length!==4||!Identity.validIdentity(p.identity)||policies.has(p.identity.instance_id)||!d.sessions.some(s=>Identity.same(s.identity,p.identity)&&s.listener_observed&&!s.draining)||!integer(p.interval_seconds,30,3600)||!integer(p.next_due_ms,0,p.interval_seconds*1000)||(p.last_admission_error!==null&&!code(p.last_admission_error)))return false
        policies.add(p.identity.instance_id)
    }
    let previous=null
    for(const e of d.events){
        if(!e||Object.keys(e).length!==4||!Identity.validIdentity(e.identity)||!integer(e.sequence,1,Number.MAX_SAFE_INTEGER)||!phase(e.previous)||!phase(e.current)||e.previous===e.current||(previous!==null&&e.sequence!==previous+1))return false
        previous=e.sequence
    }
    return previous===null?d.latest_sequence===0:d.latest_sequence===previous
}
function validGroup(request){return !!request&&Identity.id(request.id)&&integer(request.revision,1,Number.MAX_SAFE_INTEGER)&&Array.isArray(request.members)&&request.members.length<=128&&request.members.every(Identity.id)&&new Set(request.members).size===request.members.length}
function decode(raw,exit,status,op,request){
    const bad={error:"INVALID_RESPONSE"}
    if(status!==0||typeof raw!=="string"||raw.length>65536)return {error:"MONITOR_PROCESS_FAILED"}
    let e
    try{e=JSON.parse(raw)}catch(_){return bad}
    if(e?.schema_version!==1)return bad
    if(exit!==0||e.ok!==true)return {error:code(e?.error?.code)?e.error.code:"MONITOR_REQUEST_FAILED"}
    const d=e.data
    if(op==="monitor-status")return validStatus(d)?{data:d,error:""}:bad
    if(op==="session-history")return validHistory(d,request)?{data:d,error:""}:bad
    if(op==="monitor-enable"||op==="monitor-disable"){
        return d&&Object.keys(d).length===2&&Identity.same(d.identity,request.identity)&&d.interval_seconds===(op==="monitor-enable"?request.interval:null)?{data:d,error:""}:bad
    }
    if(op==="probe-group"){
        if(!validGroup(request)||!d||Object.keys(d).length!==3||d.group_id!==request.id||d.revision!==request.revision||!Array.isArray(d.rows)||d.rows.length!==request.members.length)return bad
        const seen=new Set()
        for(const row of d.rows){
            if(!row||Object.keys(row).length!==3||!request.members.includes(row.profile_id)||seen.has(row.profile_id)||(row.error!==null&&!code(row.error))||(row.identity!==null&&(!Identity.validIdentity(row.identity)||row.identity.profile_id!==row.profile_id))||(row.error===null&&row.identity===null))return bad
            seen.add(row.profile_id)
        }
        return {data:d,error:""}
    }
    return bad
}

function authority(t){return (t.host.includes(":")?"["+t.host+"]":t.host)+":"+String(t.port)}
function validHistory(d,s){
    if(!Diagnostic.validInfo(s)||!s.target||!d||Object.keys(d).length!==10||d.profile_id!==s.identity.profile_id||d.revision!==s.identity.revision||d.instance_id!==s.identity.instance_id||d.incarnation!==s.identity.incarnation||d.destination!==authority(s.target)||!integer(d.current_revision,1,Number.MAX_SAFE_INTEGER)||d.route_authorized!==false||!Array.isArray(d.attempts)||d.attempts.length>10)return false
    const m=d.metrics
    if(!m||Object.keys(m).length!==7||!integer(m.samples,0,64)||!integer(m.successes,0,m.samples)||!integer(m.failures,0,m.samples)||m.successes+m.failures!==m.samples||!integer(m.consecutive_failures,0,m.failures)||m.failure_streak_may_be_longer!==(m.samples>0&&m.consecutive_failures===m.samples))return false
    if(m.samples===0?m.success_rate_percent!==null:typeof m.success_rate_percent!=="number"||Math.abs(m.success_rate_percent-100*m.successes/m.samples)>0.000001)return false
    const l=m.latency
    if(!l||Object.keys(l).length!==6||l.samples!==m.successes)return false
    const lat=[l.min_ms,l.max_ms,l.avg_ms,l.p50_ms,l.p95_ms]
    if(l.samples===0){if(!lat.every(v=>v===null))return false}
    else if(!lat.every(v=>typeof v==="number"&&Number.isFinite(v)&&v>=0&&v<=30000)||!integer(l.min_ms,0,30000)||!integer(l.max_ms,l.min_ms,30000)||!integer(l.p50_ms,l.min_ms,l.max_ms)||!integer(l.p95_ms,l.p50_ms,l.max_ms)||l.avg_ms<l.min_ms||l.avg_ms>l.max_ms)return false
    if(d.attempts.length!==Math.min(10,m.samples))return false
    let prev=Number.MAX_SAFE_INTEGER,successes=0,failures=0
    for(const a of d.attempts){
        if(!a||Object.keys(a).length!==8||!Identity.id(a.listener_generation)||!integer(a.sequence,1,Number.MAX_SAFE_INTEGER)||a.sequence>=prev||a.protocol!==s.protocol||!integer(a.completed_at_ms,0,Number.MAX_SAFE_INTEGER)||!integer(a.duration_ms,0,Number.MAX_SAFE_INTEGER))return false
        const hasResponse=integer(a.status,100,599)&&integer(a.latency_ms,0,30000)
        if(a.error_code===null){
            if(!hasResponse||a.status<200||a.status>=300)return false
            successes++
        }else{
            if(!code(a.error_code)||(hasResponse?((a.status>=200&&a.status<300)||a.error_code!=="PROBE_HTTP_STATUS_FAILED"):(a.status!==null||a.latency_ms!==null)))return false
            failures++
        }
        prev=a.sequence
    }
    return successes<=m.successes&&failures<=m.failures&&(m.samples>10?d.next_before===prev:d.next_before===null)
}
