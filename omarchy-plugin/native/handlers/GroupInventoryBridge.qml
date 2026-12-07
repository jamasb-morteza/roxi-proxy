import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ReadGroups.js" as ReadGroups
import "../actions/ManageGroups.js" as ManageGroups
import "../dto/GroupInventory.js" as Inventory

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
    property var groups:[]
    property var nextAfter:null
    property var requestedAfter:null
    property string operation:"list"
    property var request:null
    signal completed()
    onAllowedChanged:if(!allowed){
        groups=[];nextAfter=null;checked=false;error=""
        if(recheck){retry.stop();recheck=false;notice="unconfirmed"}
        if(pending&&operation==="list"){pending=false;startDeadline.stop();deadline.stop();worker.running=false}
    }
    function load(after){
        if(!allowed||busy||after!==null&&after!==nextAfter)return false
        const argv=ReadGroups.command(home,after)
        if(!argv.length)return false
        requestedAfter=after
        return launch("list",null,argv)
    }
    function mutate(op,value,consent){
        if(!allowed||busy||!checked||error)return false
        if(!Inventory.validMutation(op,value))return false
        if(op!=="create"&&!groups.some(g=>g.id===value.id&&g.revision===value.revision))return false
        const argv=ManageGroups.command(home,op,value,consent)
        if(!argv.length)return false
        return launch(op,value,argv)
    }
    function launch(op,value,argv){
        operation=op;request=value
        if(op!=="list"){notice="requesting";mutationError=""}
        groups=[];nextAfter=null;checked=false;error=""
        pending=true
        worker.command=argv
        startDeadline.start();deadline.start()
        worker.running=true
        return true
    }
    function finish(result){
        if(!pending)return
        startDeadline.stop();deadline.stop()
        if(operation!=="list"){
            mutationError=result.error||""
            notice=mutationError||!allowed?"unconfirmed":"accepted"
            recheck=allowed
            pending=false
            if(recheck)retry.start()
        }else{
            checked=allowed
            error=allowed?(result.error||""):""
            groups=allowed&&!error?result.groups:[]
            nextAfter=allowed&&!error?result.next_after:null
            pending=false
        }
        completed()
    }
    Timer {id:retry;interval:30;repeat:true;onTriggered:{
        if(!root.allowed){stop();root.recheck=false;root.notice="unconfirmed"}
        else if(!worker.running){stop();root.recheck=false;root.load(null)}
    }}
    Timer {id:startDeadline;interval:2000;onTriggered:{worker.running=false;root.finish({error:"GROUP_CLI_UNAVAILABLE"})}}
    Timer {id:deadline;interval:35000;onTriggered:{
        if(worker.running)worker.signal(9)
        root.finish({error:"GROUP_TIMEOUT"})
    }}
    Process {
        id:worker
        stdout:StdioCollector {id:output}
        onStarted:startDeadline.stop()
        onExited:function(code,status){
            if(root.pending)root.finish(root.operation==="list"?
                Inventory.decode(output.text,code,status,root.requestedAfter):
                Inventory.decodeMutation(output.text,code,status,root.operation,root.request))
        }
    }
}
