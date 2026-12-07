import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ReadProfiles.js" as ReadProfiles
import "../dto/ProfileInventory.js" as Inventory

Scope {
    id:root
    property string home:Quickshell.env("HOME")??""
    property bool allowed:false
    property bool pending:false
    readonly property bool busy:pending||worker.running
    property bool checked:false
    property string error:""
    property var profiles:[]
    property var nextAfter:null
    property var requestedAfter:null
    signal completed()
    onAllowedChanged:if(!allowed){
        profiles=[];nextAfter=null;checked=false;error=""
        if(pending){pending=false;startDeadline.stop();deadline.stop();worker.running=false}
    }
    function load(after){
        if(!allowed||busy||after!==null&&after!==nextAfter)return false
        const argv=ReadProfiles.command(home,after)
        if(!argv.length)return false
        requestedAfter=after
        profiles=[];nextAfter=null;checked=false;error=""
        pending=true
        worker.command=argv
        startDeadline.start();deadline.start()
        worker.running=true
        return true
    }
    function finish(result){
        if(!pending)return
        pending=false;startDeadline.stop();deadline.stop()
        checked=true;error=result.error||""
        profiles=error?[]:result.profiles
        nextAfter=error?null:result.next_after
        completed()
    }
    Timer {id:startDeadline;interval:2000;onTriggered:{worker.running=false;root.finish({error:"PROFILE_CLI_UNAVAILABLE"})}}
    Timer {id:deadline;interval:35000;onTriggered:{if(worker.running)worker.signal(9);root.finish({error:"PROFILE_TIMEOUT"})}}
    Process {
        id:worker
        stdout:StdioCollector {id:output}
        onStarted:startDeadline.stop()
        onExited:function(code,status){if(root.pending)root.finish(Inventory.decode(output.text,code,status,root.requestedAfter))}
    }
}
