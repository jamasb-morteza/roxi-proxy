import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ManageApplicationPreflight.js" as Action
import "../dto/ApplicationPreflight.js" as DTO

Scope {
    id:root
    property string home:Quickshell.env("HOME")??""
    property bool allowed:false
    property bool pending:false
    readonly property bool busy:pending||worker.running
    property var apps:[]
    property var nextAfter:null
    property var review:null
    property var result:null
    property var reviewedRequest:null
    property string error:""
    property string operation:""
    property var captured:null
    property var expected:null
    property int generation:0
    property int admittedGeneration:0
    signal completed()
    function invalidate(){
        generation++
        review=null;reviewedRequest=null
    }
    onAllowedChanged:if(!allowed){
        invalidate();apps=[];nextAfter=null;result=null;error=""
        // A running probe may already have reached the destination. Do not retry.
    }
    function load(after){
        if(after!==null&&after!==nextAfter)return false
        if(!allowed||busy)return false
        invalidate();apps=[];nextAfter=null;result=null
        return launch("preflight-apps",after,null,false)
    }
    function eligible(r){return DTO.request(r)&&apps.some(a=>a.id===r.application_id&&a.revision===r.application_revision)}
    function preview(r){
        if(!allowed||busy||!eligible(r))return false
        invalidate()
        return launch("preview-preflight",JSON.parse(JSON.stringify(r)),null,false)
    }
    function apply(r,consent){
        if(!allowed||busy||consent!==true||!eligible(r)||!review||!reviewedRequest||JSON.stringify(r)!==JSON.stringify(reviewedRequest))return false
        const current=review
        invalidate();result=null
        return launch("preflight",JSON.parse(JSON.stringify(r)),current,true)
    }
    function launch(op,r,value,consent){
        const argv=Action.command(home,op,r,value,consent)
        if(!argv.length)return false
        operation=op;captured=r;expected=value;admittedGeneration=generation;error="";pending=true
        worker.command=argv;startDeadline.start();deadline.start();worker.running=true
        return true
    }
    function finish(decoded){
        if(!pending)return
        pending=false;startDeadline.stop();deadline.stop()
        if(allowed&&admittedGeneration===generation){
            error=decoded.error||""
            if(!error){
                if(operation==="preflight-apps"){apps=decoded.data.apps;nextAfter=decoded.data.next_after}
                else if(operation==="preview-preflight"){review=decoded.data;reviewedRequest=captured}
                else result=decoded.data
            }
        }
        captured=null;expected=null
        completed()
    }
    Timer {id:startDeadline;interval:2000;onTriggered:{worker.running=false;root.finish({error:"PREFLIGHT_CLI_UNAVAILABLE"})}}
    Timer {id:deadline;interval:45000;onTriggered:{if(worker.running)worker.signal(9);root.finish({error:"PREFLIGHT_TIMEOUT_UNCONFIRMED"})}}
    Process {
        id:worker
        stdout:StdioCollector{id:output}
        onStarted:startDeadline.stop()
        onExited:function(code,status){if(root.pending)root.finish(DTO.decode(output.text,code,status,root.operation,root.captured,root.expected))}
    }
}
