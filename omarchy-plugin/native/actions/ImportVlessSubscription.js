.pragma library
function command(home,operation,reviewToken,consent){
    if(!["preview","apply"].includes(operation))return []
    if(typeof home!=="string"||!home.startsWith("/")||/[\x00\r\n]/.test(home))return []
    const args=[home.replace(/\/$/,"")+"/.local/bin/roxiproxy","subscription"]
    if(operation==="preview")args.push("preview-import")
    else{
        if(consent!==true||typeof reviewToken!=="string"||!/^[0-9a-f]{64}$/.test(reviewToken))return []
        args.push("apply-import","--review-token",reviewToken,"--consent")
    }
    return args.concat(["--json"])
}
