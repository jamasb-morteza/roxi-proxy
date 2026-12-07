.pragma library
function command(home,operation,token,consent){
    if(typeof home!=="string"||!home.startsWith("/")||/[\x00\r\n]/.test(home))return []
    const args=[home.replace(/\/$/,"")+"/.local/bin/roxiproxy","profile"]
    if(operation==="preview")return args.concat(["preview-import","--json"])
    if(operation==="apply"&&consent===true&&typeof token==="string"&&/^[0-9a-f]{64}$/.test(token))return args.concat(["apply-import","--review-token",token,"--consent","--json"])
    return []
}
