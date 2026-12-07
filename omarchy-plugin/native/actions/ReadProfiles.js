.pragma library
function command(home,after) {
    if(typeof home!=="string"||!home.startsWith("/")||/[\x00\r\n]/.test(home))return []
    if(after!==null&&!/^[0-9a-f]{32}$/.test(after))return []
    const args=[home.replace(/\/$/,"")+"/.local/bin/roxiproxy","profiles","--limit","25","--json"]
    if(after!==null)args.push("--after",after)
    return args
}
