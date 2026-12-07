.pragma library
.import "../dto/GroupInventory.js" as DTO

function command(home,op,request,consent){
    if(consent!==true||typeof home!=="string"||!home.startsWith("/")||/[\x00\r\n]/.test(home)||!DTO.validMutation(op,request))return []
    const args=[home.replace(/\/$/,"")+"/.local/bin/roxiproxy","group",op]
    if(op!=="create")args.push(request.id,"--revision",String(request.revision))
    if(op==="create"||op==="rename")args.push("--label="+request.label)
    if(op==="replace-members")for(const id of request.members)args.push("--member",id)
    return args.concat(["--consent","--json"])
}
