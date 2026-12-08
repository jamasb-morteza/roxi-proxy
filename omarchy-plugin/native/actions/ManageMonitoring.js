.pragma library
.import "../dto/Connections.js" as Identity
.import "../dto/Monitoring.js" as DTO
.import "../dto/NativeDiagnostics.js" as Diagnostic
function command(home,op,request,consent){
    if(typeof home!=="string"||!home.startsWith("/")||/[\x00\r\n]/.test(home))return []
    const args=[home.replace(/\/$/,"")+"/.local/bin/roxiproxy","native-diagnostic",op]
    if(op==="monitor-status")return args.concat(["--json"])
    if(op==="session-history"&&Diagnostic.validInfo(request)&&request.target){
        const id=request.identity
        return [args[0],"profile","session-history",id.profile_id,"--revision",String(id.revision),"--instance-id",id.instance_id,"--incarnation",id.incarnation,"--host="+request.target.host,"--port",String(request.target.port),"--limit","10","--json"]
    }
    if(consent!==true)return []
    if(op==="probe-group"&&DTO.validGroup(request))return args.concat([request.id,"--revision",String(request.revision),"--consent","--json"])
    if(!request||!Identity.validIdentity(request.identity))return []
    const id=request.identity
    args.push(id.instance_id,"--incarnation",id.incarnation,"--profile-id",id.profile_id,"--revision",String(id.revision))
    if(op==="monitor-enable"){
        if(!DTO.integer(request.interval,30,3600))return []
        args.push("--interval-seconds",String(request.interval))
    }else if(op!=="monitor-disable")return []
    return args.concat(["--consent","--json"])
}
