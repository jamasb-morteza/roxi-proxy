.pragma library
.import "TransferProgress.js" as Common
function valid(t,id) {
    const cap=t?.file==="engine.json"?65536:t?.file==="engine.sig"?128:t?.file===id?134217728:0
    return cap>0 && Object.keys(t).length===6 && Number.isSafeInteger(t.received)&&t.received>=0&&t.received<=cap
        && (t.total===null||Number.isSafeInteger(t.total)&&t.total>0&&t.total<=cap&&t.received<=t.total)
        && (t.bytes_per_second===null||Number.isSafeInteger(t.bytes_per_second)&&t.bytes_per_second>0&&t.bytes_per_second<=1000000000)
        && typeof t.complete==="boolean"&&(!t.complete||t.received>0&&(t.total===null||t.received===t.total))
        && (t.eta_seconds===null||Number.isSafeInteger(t.eta_seconds)&&t.total!==null&&t.bytes_per_second!==null&&t.eta_seconds===Math.ceil((t.total-t.received)/t.bytes_per_second))
}
function accept(previous,line,id) {
    if(typeof line!=="string"||line.length>512)return previous
    let e
    try{e=JSON.parse(line)}catch(_){return previous}
    if(!e||Object.keys(e).length!==1||!valid(e.engine_transfer,id))return previous
    const t=e.engine_transfer, files=["engine.json","engine.sig",id]
    if(!previous)return t.file===files[0]&&t.received===0&&!t.complete?t:previous
    if(previous.file===t.file)return !previous.complete&&previous.total===t.total&&t.received>=previous.received?t:previous
    return previous.complete&&files.indexOf(t.file)===files.indexOf(previous.file)+1&&t.received===0&&!t.complete?t:previous
}
function summary(t) {
    if(!t)return ""
    let parts=[Common.formatBytes(t.received)+(t.total===null?" / ?":" / "+Common.formatBytes(t.total))]
    if(t.bytes_per_second!==null)parts.push(Common.formatBytes(t.bytes_per_second)+"/s avg")
    if(t.eta_seconds!==null&&!t.complete)parts.push("ETA ~"+t.eta_seconds+" s")
    return parts.join(" · ")
}
