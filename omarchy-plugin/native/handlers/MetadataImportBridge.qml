import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ManageMetadataImport.js" as Action
import "../dto/MetadataImport.js" as DTO
import "../dto/MetadataReimport.js" as Reimport

Scope {
    id:root
    property string home:Quickshell.env("HOME")??""
    property bool allowed:false
    property string mode:"import"
    property string operationMode:""
    onModeChanged:invalidate()
    property bool pending:false
    readonly property bool busy:pending||worker.running
    property var preview:null
    property var receipt:null
    property string error:""
    property string notice:""
    property string operation:""
    property string reviewedInput:""
    property string payload:""
    property var expectedPreview:null
    readonly property bool canApply:allowed&&!busy&&(mode==="reimport"?Reimport.canApply(preview):mode==="import"&&DTO.canApply(preview))
    signal completed()
    function invalidate(){
        preview=null;reviewedInput="";receipt=null
        if(!busy){error="";notice=""}
    }
    onAllowedChanged:if(!allowed){
        invalidate()
        if(pending&&operation==="preview"){
            pending=false;payload="";startDeadline.stop();deadline.stop();worker.running=false
        }
        if(pending&&operation==="apply")notice="unconfirmed"
    }
    function bounded(raw){return mode==="reimport"?Reimport.bounded(raw):mode==="import"?DTO.bounded(raw):null}
    function review(raw){
        if(!allowed||busy)return false
        invalidate()
        const normalized=bounded(raw)
        if(normalized===null){error="INVALID_METADATA_BATCH";return false}
        return launch("preview",normalized,null,false)
    }
    function apply(raw,consent){
        if(!canApply||consent!==true||bounded(raw)!==reviewedInput)return false
        const selected=preview
        preview=null
        return launch("apply",reviewedInput,selected,true)
    }
    function launch(op,input,expected,consent){
        const argv=Action.command(home,op,expected?.review_token,consent,mode)
        if(!argv.length)return false
        operationMode=mode;operation=op;payload=input;expectedPreview=expected;error="";receipt=null
        notice=op==="apply"?"requesting":""
        pending=true
        worker.command=argv
        worker.stdinEnabled=true
        startDeadline.start();deadline.start();worker.running=true
        return true
    }
    function finish(result){
        if(!pending)return
        startDeadline.stop();deadline.stop()
        pending=false
        if(operation==="preview"){
            preview=allowed&&mode===operationMode&&!result.error?result.data:null
            reviewedInput=preview?payload:""
            error=allowed?(result.error||""):""
        }else{
            receipt=allowed&&mode===operationMode&&!result.error?result.data:null
            notice=receipt?"committed":"unconfirmed"
            error=allowed?(result.error||""):""
            reviewedInput=""
        }
        payload="";expectedPreview=null
        completed()
    }
    Timer {id:startDeadline;interval:2000;onTriggered:{worker.running=false;root.finish({error:"IMPORT_CLI_UNAVAILABLE"})}}
    Timer {id:deadline;interval:35000;onTriggered:{
        if(worker.running)worker.signal(9)
        root.finish({error:"IMPORT_TIMEOUT"})
    }}
    Process {
        id:worker
        stdout:StdioCollector {id:output}
        onStarted:{
            startDeadline.stop()
            if(root.pending){write(root.payload);stdinEnabled=false}
        }
        onExited:function(code,status){
            if(root.pending)root.finish(root.operation==="preview"?
                (root.operationMode==="reimport"?Reimport.decodePreview(output.text,code,status,root.payload):DTO.decodePreview(output.text,code,status,JSON.parse(root.payload).profiles.length)):
                (root.operationMode==="reimport"?Reimport.decodeReceipt(output.text,code,status,root.expectedPreview):DTO.decodeReceipt(output.text,code,status,root.expectedPreview)))
        }
    }
}
