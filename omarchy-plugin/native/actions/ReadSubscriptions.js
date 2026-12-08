.pragma library
.import "../dto/GroupInventory.js" as Group
function command(home,op,id,cursor){
    if(typeof home!=="string"||!home.startsWith("/")||/[\x00\r\n]/.test(home))return []
    const args=[home.replace(/\/$/,"")+"/.local/bin/roxiproxy","subscription"]
    if(op==="list"){
        if(cursor!==null&&!Group.validId(cursor))return []
        args.push("list","--limit","5")
        if(cursor!==null)args.push("--after",cursor)
    }else if(op==="history"){
        if(!Group.validId(id)||cursor!==null&&(!Number.isSafeInteger(cursor)||cursor<1))return []
        args.push("history",id,"--limit","10")
        if(cursor!==null)args.push("--before",String(cursor))
    }else return []
    return args.concat(["--json"])
}
