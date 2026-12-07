.pragma library
.import "../dto/Connections.js" as Connections
function command(home,target,consent){
    if(typeof home!=="string"||!home.startsWith("/")||/[\x00\r\n]/.test(home))return []
    const cli=home.replace(/\/$/,"")+"/.local/bin/roxiproxy"
    if(target===null)return [cli,"connections","--json"]
    if(consent!==true||!Connections.validIdentity(target))return []
    return [cli,"stop-connection",target.instance_id,"--incarnation",target.incarnation,
        "--profile-id",target.profile_id,"--revision",String(target.revision),"--consent","--json"]
}
