import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ManageEngine.js" as ManageEngine
import "../dto/EngineCatalog.js" as EngineCatalog
import "../dto/InstallerDiagnostics.js" as Diagnostics

Scope {
    id: root
    property url bootstrapUrl: Qt.resolvedUrl("../../bin/roxiproxy-bootstrap")
    property url bundleUrl: Qt.resolvedUrl("../../payload")
    property bool blocked: false
    readonly property bool busy: pending || worker.running || refreshQueued
    readonly property bool mutating: pending && kind==="install"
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
        outcome="running";operationError="";phases=[];elapsed=0;began=Date.now()
        logs=Diagnostics.append([],"info","INSTALL_CONSENT_ACCEPTED")
        return launch(args,"install")
    }
    function launch(args,operation) {
        if (!args.length) {
            catalogError="INVALID_BOOTSTRAP_PATH"
            return false
        }
        pending=true;kind=operation;started=false
        startDeadline.restart()
        deadline.interval=operation==="install"?300000:60000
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
    function fail(code) {
        if (!pending) return
        startDeadline.stop();deadline.stop()
        if (kind==="install") finishInstall(code)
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
                root.refresh()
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
            else root.finishCatalog(EngineCatalog.decode(output.text,exitCode,exitStatus))
        }
    }
}
