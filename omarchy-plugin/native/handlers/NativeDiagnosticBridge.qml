import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ManageDiagnostic.js" as Action
import "../dto/NativeDiagnostics.js" as DTO
import "../dto/Connections.js" as Identity

Scope {
    id:root
    property string home:Quickshell.env("HOME")??""
    property bool allowed:false
    property bool pending:false
    property bool recheck:false
    readonly property bool busy:pending||worker.running||recheck
    property bool checked:false
    property string error:""
    property string mutationError:""
    property string notice:""
    property var sessions:[]
    property string operation:"list"
    property var request:null
    signal completed()
    onAllowedChanged:if(!allowed){
        sessions=[];checked=false;error=""
        if(recheck){retry.stop();recheck=false;notice="unconfirmed"}
        if(pending&&operation==="list"){pending=false;startDeadline.stop();deadline.stop();worker.running=false}
    }
    function refresh(){
        return launch("list",null,false)
    }
    function start(request,consent){
        if(!checked||!DTO.validStart(request)||sessions.some(s=>s.identity.instance_id===request.instance_id))return false
        return launch("start",request,consent)
    }
    function mutate(op,identity,consent){
        if(!["probe","stop"].includes(op)||!checked||!sessions.some(s=>Identity.same(s.identity,identity)&&!s.draining&&(op==="stop"||s.listener_observed&&s.health!=="checking")))return false
        return launch(op,identity,consent)
    }
    function launch(op,value,consent){
        if(!allowed||busy)return false
        const argv=Action.command(home,op,value,consent)
        if(!argv.length)return false
        operation=op;request=value;pending=true
        sessions=[];checked=false;error=""
        if(op!=="list"){notice="requesting";mutationError=""}
        worker.command=argv;startDeadline.start();deadline.start();worker.running=true
        return true
    }
    function finish(result){
        if(!pending)return
        startDeadline.stop();deadline.stop()
        if(operation!=="list"){
            mutationError=result.error||""
            notice=mutationError?"unconfirmed":operation+"_accepted"
            recheck=allowed
            pending=false
            if(recheck)retry.start()
        }else{
            checked=allowed
            error=allowed?(result.error||""):""
            sessions=allowed&&!error?result.sessions:[]
            pending=false
        }
        completed()
    }
    Timer {id:retry;interval:30;repeat:true;onTriggered:{
        if(!root.allowed){stop();root.recheck=false;root.notice="unconfirmed"}
        else if(!worker.running){stop();root.recheck=false;root.refresh()}
    }}
    Timer {id:startDeadline;interval:2000;onTriggered:{worker.running=false;root.finish({error:"DIAGNOSTIC_CLI_UNAVAILABLE"})}}
    Timer {id:deadline;interval:35000;onTriggered:{if(worker.running)worker.signal(9);root.finish({error:"DIAGNOSTIC_TIMEOUT"})}}
    Process {
        id:worker
        stdout:StdioCollector {id:output}
        onStarted:startDeadline.stop()
        onExited:function(code,status){if(root.pending)root.finish(DTO.decode(output.text,code,status,root.operation,root.request))}
    }
}
