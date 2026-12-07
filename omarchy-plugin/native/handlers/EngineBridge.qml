import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ManageEngine.js" as ManageEngine
import "../dto/EngineCatalog.js" as EngineCatalog
import "../dto/InstallerDiagnostics.js" as Diagnostics
import "../dto/EngineTransfer.js" as EngineTransfer
import "../dto/EngineVersions.js" as EngineVersions

Scope {
    id: root
    property url bootstrapUrl: Qt.resolvedUrl("../../bin/roxiproxy-bootstrap")
    property url bundleUrl: Qt.resolvedUrl("../../payload")
    property bool blocked: false
    readonly property bool busy: pending || worker.running || refreshQueued
    readonly property bool mutating: pending && ["install","maintenance"].includes(kind)
    property bool pending: false
    property bool refreshQueued: false
    property bool started: false
    property string kind: ""
    property var engines: []
    property string catalogError: ""
    property string targetId: ""
    property string targetVersion: ""
    property string outcome: ""
    property string operationError: ""
    property var phases: []
    property var logs: []
    property var transfer: null
    property string operation: "install"
    property string versionEngine: ""
    property var versions: null
    property string versionsError: ""
    property bool online: false
    property string refreshKind: "catalog"
    property double began: 0
    property real elapsed: -1
    signal completed()

    function refresh() {
        if (busy || blocked) return false
        catalogError=""
        return launch(ManageEngine.catalog(bootstrapUrl,bundleUrl),"catalog")
    }
    function install(id,consent) {
        if (busy || blocked || catalogError) return false
        const args=ManageEngine.install(bootstrapUrl,bundleUrl,engines,id,consent)
        if (!args.length) return false
        targetId=id
        targetVersion=engines.find(t=>t.id===id).plan.version
        versions=null;versionsError=""
        online=engines.find(t=>t.id===id).plan.state==="available_online"
        operation="install";transfer=null
        outcome="running";operationError="";phases=[];elapsed=0;began=Date.now()
        logs=Diagnostics.append([],"info","INSTALL_CONSENT_ACCEPTED")
        return launch(args,"install")
    }
    function loadVersions(id){
        if(busy||blocked)return false
        const args=ManageEngine.versions(bootstrapUrl,id)
        if(!args.length)return false
        versionEngine=id;versions=null;versionsError=""
        return launch(args,"versions")
    }
    function maintain(id,version,action,consent){
        if(busy||blocked||versionsError)return false
        const args=ManageEngine.maintenance(bootstrapUrl,bundleUrl,versions,id,version,action,consent)
        if(!args.length)return false
        targetId=id;targetVersion=version;operation=action;online=false;transfer=null
        outcome="running";operationError="";phases=[];elapsed=0;began=Date.now()
        logs=Diagnostics.append([],"info","MAINTENANCE_CONSENT_ACCEPTED")
        return launch(args,"maintenance")
    }
    function launch(args,operation) {
        if (!args.length) {
            catalogError="INVALID_BOOTSTRAP_PATH"
            return false
        }
        pending=true;kind=operation;started=false
        startDeadline.restart()
        deadline.interval=["install","maintenance"].includes(operation)?300000:60000
        deadline.restart()
        worker.command=args
        worker.running=true
        return true
    }
    function finishInstall(error) {
        elapsed=Math.max(0,(Date.now()-began)/1000)
        operationError=error
        outcome=error?"failed":"verifying_status"
        logs=Diagnostics.append(logs,error?"error":"info",error||"ENGINE_RESULT_RECHECK_REQUIRED")
        refreshKind=kind==="maintenance"?"versions":"catalog"
        refreshQueued=true
        pending=false
        refreshTimer.start()
        completed()
    }
    function finishCatalog(result) {
        catalogError=result.error||""
        engines=result.engines||[]
        if (outcome==="verifying_status") {
            const tile=engines.find(t=>t.id===targetId)
            const confirmed=!catalogError && tile?.plan?.state==="installed_verified" && tile.plan.version===targetVersion
            outcome=confirmed?"confirmed":"unverified"
            logs=Diagnostics.append(logs,confirmed?"success":"warning",confirmed?"ENGINE_FILES_CONFIRMED":"ENGINE_FILES_UNVERIFIED")
        }
        pending=false
        completed()
    }
    function finishVersions(result){
        versionsError=result.error||""
        versions=result.error?null:result
        if(outcome==="verifying_status"&&operation!=="install"){
            const entry=versions?.entries.find(v=>v.version===targetVersion)
            const confirmed=!versionsError&&versions?.engine===targetId&&(
                operation==="select"?versions.selected===targetVersion&&entry?.verified===true:
                operation==="unselect"?versions.selected===null&&entry?.verified===true:
                operation==="repair"?entry?.verified===true:
                operation==="uninstall"?!entry:false)
            outcome=confirmed?"confirmed":"unverified"
            logs=Diagnostics.append(logs,confirmed?"success":"warning",confirmed?"ENGINE_FILES_CONFIRMED":"ENGINE_FILES_UNVERIFIED")
        }
        pending=false
        if(operation!=="install"&&["confirmed","unverified","failed"].includes(outcome)&&kind==="versions"&&refreshKind==="versions"){
            refreshKind="catalog"
            refreshQueued=true
            refreshTimer.start()
        }
        completed()
    }
    function fail(code) {
        if (!pending) return
        startDeadline.stop();deadline.stop()
        if (mutating) finishInstall(code)
        else if(kind==="versions")finishVersions({error:code})
        else finishCatalog({error:code})
    }
    Timer {
        interval:1000
        repeat:true
        running:root.outcome==="running"||root.outcome==="verifying_status"
        onTriggered:root.elapsed=Math.max(0,(Date.now()-root.began)/1000)
    }
    Timer {
        id:refreshTimer
        interval:25
        repeat:true
        onTriggered:{
            if (!worker.running && !root.blocked) {
                stop()
                root.refreshQueued=false
                if(root.refreshKind==="versions")root.loadVersions(root.targetId)
                else root.refresh()
            }
        }
    }
    Timer {
        id:startDeadline
        interval:2000
        onTriggered:if(root.pending&&!root.started){worker.running=false;root.fail("BOOTSTRAP_UNAVAILABLE")}
    }
    Timer {
        id:deadline
        onTriggered:{
            if(!root.pending)return
            if(root.mutating) root.logs=Diagnostics.append(root.logs,"warning","OPERATION_TAKING_LONGER")
            else {if(worker.running)worker.signal(9);root.fail("BOOTSTRAP_TIMEOUT")}
        }
    }
    Process {
        id:worker
        stdout:StdioCollector {id:output}
        stderr:SplitParser {
            onRead:line=>{
                if(!root.mutating)return
                if(line.length<=512){
                    let event
                    try{event=JSON.parse(line)}catch(_){}
                    if(event?.history_warning==="HISTORY_UNAVAILABLE"&&Object.keys(event).length===1){
                        root.logs=Diagnostics.append(root.logs,"warning","HISTORY_UNAVAILABLE");return
                    }
                    if(root.operation!=="install"&&event?.engine_stage==="applying_maintenance"&&Object.keys(event).length===1&&root.phases.length===0){
                        root.phases=["applying_maintenance"];root.logs=Diagnostics.append(root.logs,"info","applying_maintenance");return
                    }
                }
                if(root.online&&root.phases.slice(-1)[0]==="downloading"){
                    const transfer=EngineTransfer.accept(root.transfer,line,root.targetId)
                    if(transfer!==root.transfer){root.transfer=transfer;return}
                }
                const next=EngineCatalog.stage(root.phases,line)
                if(next!==root.phases){
                    root.phases=next
                    root.logs=Diagnostics.append(root.logs,"info",next[next.length-1])
                }
            }
        }
        onStarted:{root.started=true;startDeadline.stop()}
        onExited:function(exitCode,exitStatus){
            if(!root.pending)return
            startDeadline.stop();deadline.stop()
            if(root.kind==="install")root.finishInstall(EngineCatalog.decodeInstall(output.text,exitCode,exitStatus,root.targetId,root.targetVersion))
            else if(root.kind==="maintenance")root.finishInstall(EngineVersions.mutationError(output.text,exitCode,exitStatus,root.targetId,root.targetVersion,root.operation))
            else if(root.kind==="versions")root.finishVersions(EngineVersions.decode(output.text,exitCode,exitStatus,root.versionEngine))
            else root.finishCatalog(EngineCatalog.decode(output.text,exitCode,exitStatus))
        }
    }
}
