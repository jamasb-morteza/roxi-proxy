import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ManageConnection.js" as Action
import "../dto/Connections.js" as DTO

Scope {
    id:root
    property string home:Quickshell.env("HOME")??""
    property bool allowed:false
    property bool pending:false
    property bool recheck:false
    readonly property bool busy:pending||worker.running||recheck
    property bool checked:false
    property string error:""
    property string stopError:""
    property string stopState:""
    property var connections:[]
    property var target:null
    property var observedStop:null
    signal completed()
    onAllowedChanged:if(!allowed){
        connections=[];checked=false;error=""
        if(recheck){recheck=false;retry.stop();stopState="unconfirmed"}
        if(pending&&target===null){pending=false;startDeadline.stop();deadline.stop();worker.running=false}
    }
    function refresh(){
        if(!allowed||busy)return false
        return launch(null,false)
    }
    function stop(identity,consent){
        if(!allowed||busy||consent!==true||!connections.some(c=>DTO.same(c.identity,identity)&&c.phase!=="stopping"))return false
        stopError="";stopState="requesting";observedStop=identity
        return launch(identity,true)
    }
    function launch(identity,consent){
        const argv=Action.command(home,identity,consent)
        if(!argv.length)return false
        target=identity;connections=[];checked=false;error="";pending=true
        worker.command=argv;startDeadline.start();deadline.start();worker.running=true
        return true
    }
    function finish(result){
        if(!pending)return
        startDeadline.stop();deadline.stop()
        const mutation=target!==null
        if(mutation){
            stopError=result.error||""
            stopState=stopError?"unconfirmed":"accepted"
            recheck=allowed
            pending=false
            if(recheck)retry.start()
        }else{
            checked=allowed
            error=allowed?(result.error||""):""
            connections=allowed&&!error?result.connections:[]
            if(observedStop!==null&&stopState!=="requesting"){
                if(!allowed||error)stopState="unconfirmed"
                else if(connections.some(c=>DTO.same(c.identity,observedStop)))stopState=stopError?"unconfirmed":"awaiting_exit"
                else stopState="no_longer_listed"
            }
            pending=false
        }
        completed()
    }
    Timer {id:retry;interval:30;repeat:true;onTriggered:{
        if(!root.allowed){stop();root.recheck=false;root.stopState="unconfirmed"}
        else if(!worker.running){stop();root.recheck=false;root.refresh()}
    }}
    Timer {id:startDeadline;interval:2000;onTriggered:{worker.running=false;root.finish({error:"CONNECTION_CLI_UNAVAILABLE"})}}
    Timer {id:deadline;interval:35000;onTriggered:{
        if(worker.running)worker.signal(9)
        root.finish({error:"CONNECTION_TIMEOUT"})
    }}
    Process {
        id:worker
        stdout:StdioCollector {id:output}
        onStarted:startDeadline.stop()
        onExited:function(code,status){if(root.pending)root.finish(DTO.decode(output.text,code,status,root.target))}
    }
}
