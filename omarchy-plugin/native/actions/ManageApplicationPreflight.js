.pragma library
.import "../dto/ApplicationPreflight.js" as DTO
function command(home,op,r,review,consent){
    if(typeof home!=="string"||!home.startsWith("/")||/[\x00\r\n]/.test(home))return []
    const args=[home.replace(/\/$/,"")+"/.local/bin/roxiproxy","application",op]
    if(op==="preflight-apps"){
        if(r!==null&&!DTO.id(r))return []
        if(r!==null)args.push("--after="+r)
        return args.concat(["--json"])
    }
    if(!DTO.request(r))return []
    args.push(r.application_id,"--profile-id",r.profile_id,"--profile-revision",String(r.profile_revision),"--host="+r.host,"--port",String(r.port),"--timeout-ms",String(r.timeout_ms))
    if(r.alternative)args.push("--alternative")
    if(op==="preflight"){
        if(consent!==true||!DTO.review(review,r,false))return []
        args.push("--review-token",review.review_token,"--consent")
    }else if(op!=="preview-preflight")return []
    return args.concat(["--json"])
}
