import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ManageMonitoring.js" as Action
import "../dto/Monitoring.js" as DTO
import "../dto/Connections.js" as Identity

Scope {
    id:root
    property string home:Quickshell.env("HOME")??""
    property bool allowed:false
    property bool pending:false
    readonly property bool busy:pending||worker.running
    property var report:null
    property var receipt:null
    property var history:null
    property string historyError:""
    property string error:""
    property string notice:""
    property string operation:""
    property var request:null
    signal completed()
    onAllowedChanged:if(!allowed){
        report=null;receipt=null;history=null;historyError="";error="";notice=""
        if(pending&&["monitor-status","session-history"].includes(operation)){pending=false;startDeadline.stop();deadline.stop();worker.running=false}
    }
    function refresh(){return launch("monitor-status",null,false)}
    function readHistory(session){
        if(!report||!report.sessions.some(s=>Identity.same(s.identity,session?.identity)&&s.target?.host===session?.target?.host&&s.target?.port===session?.target?.port))return false
        return launch("session-history",session,false)
    }
    function setPolicy(identity,interval,consent){
        if(!report||!report.sessions.some(s=>Identity.same(s.identity,identity)&&s.listener_observed&&!s.draining))return false
        return launch(interval===null?"monitor-disable":"monitor-enable",{identity:identity,interval:interval},consent)
    }
    function probeGroup(group,consent){return launch("probe-group",group,consent)}
    function launch(op,value,consent){
        if(!allowed||busy)return false
        const argv=Action.command(home,op,value,consent)
        if(!argv.length)return false
        operation=op;request=value;pending=true;if(op!=="session-history")report=null;receipt=null;history=null;historyError="";error="";notice=""
        worker.command=argv;startDeadline.start();deadline.start();worker.running=true
        return true
    }
    function finish(result){
        if(!pending)return
        startDeadline.stop();deadline.stop();pending=false
        if(allowed){
            if(operation==="session-history"){
                historyError=result.error||""
                history=historyError?null:result.data
                completed()
                return
            }
            error=result.error||""
            if(operation==="monitor-status"){report=error?null:result.data}
            else{receipt=error?null:result.data;notice=error?"unconfirmed":"accepted"}
        }
        completed()
    }
    Timer {id:startDeadline;interval:2000;onTriggered:{worker.running=false;root.finish({error:"MONITOR_CLI_UNAVAILABLE"})}}
    Timer {id:deadline;interval:35000;onTriggered:{if(worker.running)worker.signal(9);root.finish({error:"MONITOR_TIMEOUT"})}}
    Process{
        id:worker
        stdout:StdioCollector{id:output}
        onStarted:startDeadline.stop()
        onExited:function(code,status){if(root.pending)root.finish(DTO.decode(output.text,code,status,root.operation,root.request))}
    }
}
