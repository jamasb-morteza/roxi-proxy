import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ReadSubscriptions.js" as Action
import "../dto/SubscriptionInventory.js" as DTO

Scope {
    id:root
    property string home:Quickshell.env("HOME")??""
    property bool allowed:false
    property bool pending:false
    readonly property bool busy:pending||worker.running
    property var subscriptions:[]
    property var nextAfter:null
    property bool checked:false
    property var history:null
    property string selected:""
    property string error:""
    property string historyError:""
    property string operation:""
    property var cursor:null
    signal completed()
    onAllowedChanged:if(!allowed){
        pending=false;startDeadline.stop();deadline.stop();worker.running=false
        subscriptions=[];nextAfter=null;checked=false;history=null;selected="";error="";historyError=""
    }
    function load(after){
        if(!allowed||busy||after!==null&&after!==nextAfter)return false
        const argv=Action.command(home,"list","",after)
        if(!argv.length)return false
        subscriptions=[];nextAfter=null;checked=false;history=null;selected="";error="";historyError=""
        return launch("list",after,argv)
    }
    function loadHistory(id,before){
        if(!allowed||busy||!subscriptions.some(s=>s.id===id)||before!==null&&(selected!==id||before!==history?.next_before))return false
        const argv=Action.command(home,"history",id,before)
        if(!argv.length)return false
        selected=id;history=null;historyError=""
        return launch("history",before,argv)
    }
    function launch(op,position,argv){
        operation=op;cursor=position;pending=true
        worker.command=argv
        startDeadline.start();deadline.start();worker.running=true
        return true
    }
    function finish(result){
        if(!pending)return
        startDeadline.stop();deadline.stop()
        pending=false
        if(operation==="list"){
            checked=allowed;error=allowed?result.error:""
            subscriptions=allowed&&!error?result.data.subscriptions:[]
            nextAfter=allowed&&!error?result.data.next_after:null
        }else{
            historyError=allowed?result.error:""
            history=allowed&&!historyError?result.data:null
        }
        completed()
    }
    Timer {id:startDeadline;interval:2000;onTriggered:{worker.running=false;root.finish({error:"SUBSCRIPTION_CLI_UNAVAILABLE"})}}
    Timer {id:deadline;interval:15000;onTriggered:{if(worker.running)worker.signal(9);root.finish({error:"SUBSCRIPTION_TIMEOUT"})}}
    Process {
        id:worker
        stdout:StdioCollector {id:output}
        onStarted:startDeadline.stop()
        onExited:function(code,status){if(root.pending)root.finish(DTO.decode(output.text,code,status,root.operation,root.selected,root.cursor))}
    }
}
