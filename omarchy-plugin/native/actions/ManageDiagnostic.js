.pragma library
.import "../dto/NativeDiagnostics.js" as DTO
.import "../dto/Connections.js" as Identity

function command(home,operation,request,consent){
    if(typeof home!=="string"||!home.startsWith("/")||/[\x00\r\n]/.test(home))return []
    const cli=home.replace(/\/$/,"")+"/.local/bin/roxiproxy"
    const args=[cli,"native-diagnostic",operation]
    if(operation==="list")return args.concat(["--json"])
    if(consent!==true)return []
    if(operation==="start"&&DTO.validStart(request))return args.concat([request.instance_id,"--profile-id",request.profile_id,"--revision",String(request.revision),"--host",request.target.host,"--port",String(request.target.port),"--consent","--json"])
    if(["probe","stop"].includes(operation)&&Identity.validIdentity(request))return args.concat([request.instance_id,"--incarnation",request.incarnation,"--profile-id",request.profile_id,"--revision",String(request.revision),"--consent","--json"])
    return []
}
