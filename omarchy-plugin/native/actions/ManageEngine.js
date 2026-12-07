.pragma library
.import "DiscoverCore.js" as DiscoverCore
function catalog(executableUrl,bundleUrl) {
    const executable=DiscoverCore.localPath(executableUrl), bundle=DiscoverCore.localPath(bundleUrl)
    return executable && bundle ? [executable,"engine-catalog","--bundle",bundle] : []
}
function install(executableUrl,bundleUrl,engines,id,consent) {
    if (consent!==true || !["sing-box","xray"].includes(id)) return []
    const tile=engines.find(t=>t.id===id)
    if (!tile || tile.plan?.state!=="available_verified") return []
    const executable=DiscoverCore.localPath(executableUrl), bundle=DiscoverCore.localPath(bundleUrl)
    return executable && bundle ? [executable,"engine-install",id,"--version",tile.plan.version,"--bundle",bundle+"/engines/"+id,"--consent"] : []
}
