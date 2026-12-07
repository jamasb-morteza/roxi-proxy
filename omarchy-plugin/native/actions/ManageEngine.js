.pragma library
.import "DiscoverCore.js" as DiscoverCore
function catalog(executableUrl,bundleUrl) {
    const executable=DiscoverCore.localPath(executableUrl), bundle=DiscoverCore.localPath(bundleUrl)
    return executable && bundle ? [executable,"engine-catalog","--bundle",bundle] : []
}
function install(executableUrl,bundleUrl,engines,id,consent) {
    if (consent!==true || !["sing-box","xray"].includes(id)) return []
    const tile=engines.find(t=>t.id===id)
    if (!tile || !["available_verified","available_online"].includes(tile.plan?.state)) return []
    const executable=DiscoverCore.localPath(executableUrl), bundle=DiscoverCore.localPath(bundleUrl)
    if(tile.plan.state==="available_online")return executable?[executable,"engine-download",id,"--version",tile.plan.version,"--consent"]:[]
    return executable && bundle ? [executable,"engine-install",id,"--version",tile.plan.version,"--bundle",bundle+"/engines/"+id,"--consent"] : []
}

function versions(executableUrl,id) {
    const executable=DiscoverCore.localPath(executableUrl)
    return executable&&["sing-box","xray"].includes(id)?[executable,"engine-versions",id]:[]
}
function maintenance(executableUrl,bundleUrl,snapshot,id,version,operation,consent){
    if(consent!==true||snapshot?.engine!==id||!["select","unselect","uninstall","repair"].includes(operation))return []
    const entry=snapshot.entries.find(e=>e.version===version)
    if(!entry||operation!=="repair"&&!entry.verified||operation==="uninstall"&&snapshot.selected===version||operation==="unselect"&&snapshot.selected!==version)return []
    const executable=DiscoverCore.localPath(executableUrl),bundle=DiscoverCore.localPath(bundleUrl)
    if(!executable||operation==="repair"&&!bundle)return []
    const args=[executable,"engine-"+operation,id,"--version",version,"--consent"]
    if(operation==="repair")args.push("--bundle",bundle+"/engines/"+id)
    return args
}
