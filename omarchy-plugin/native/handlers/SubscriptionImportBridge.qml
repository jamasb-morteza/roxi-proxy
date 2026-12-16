import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ImportVlessSubscription.js" as Action
import "../dto/SubscriptionImport.js" as DTO

Scope {
    id:root
    property string home:Quickshell.env("HOME")??""
    property bool allowed:false
    property bool pending:false
    readonly property bool busy:pending||worker.running
    property string operation:""
    property string payload:""
    property string reviewedSource:""
    property var expectedPreview:null
    property var preview:null
    property var receipt:null
    property string error:""
    property string notice:""
    property bool reviewBlocked:false
    readonly property bool canApply:allowed&&!busy&&!reviewBlocked&&DTO.canApply(preview)&&reviewedSource.length>0
    signal completed()
    signal clearSource()

    onAllowedChanged:if(!allowed){
        if(pending){
            const uncertain=operation==="apply"
            pending=false;startDeadline.stop();deadline.stop();worker.running=false
            if(uncertain){notice="unconfirmed";reviewBlocked=true}
        }
        payload="";reviewedSource="";expectedPreview=null;preview=null;receipt=null
        if(!reviewBlocked)notice=""
        error="";clearSource()
    }

    function invalidate(){
        preview=null;reviewedSource="";receipt=null
        if(!busy){error="";notice=""}
    }
    function previewImport(source){
        if(!allowed||busy||reviewBlocked)return false
        invalidate()
        if(!DTO.sourceWithinLimit(source)){error="INVALID_SUBSCRIPTION_SOURCE";return false}
        return launch("preview",source,null)
    }
    function applyImport(source,consent){
        if(!canApply||consent!==true||source!==reviewedSource)return false
        const selected=preview
        return launch("apply",reviewedSource,selected)
    }
    function launch(op,source,expected){
        const argv=Action.command(home,op,expected?.review_token,op==="apply")
        if(!argv.length)return false
        operation=op;payload=source;expectedPreview=expected;error="";receipt=null
        notice=op==="apply"?"requesting":""
        pending=true;worker.command=argv;worker.stdinEnabled=true
        startDeadline.start();deadline.start();worker.running=true
        return true
    }
    function finish(result){
        if(!pending)return
        startDeadline.stop();deadline.stop();pending=false
        if(operation==="preview"){
            preview=allowed&&!result.error?result.data:null
            reviewedSource=preview?payload:""
            error=allowed?(result.error||""):""
        }else{
            receipt=allowed&&!result.error?result.data:null
            notice=receipt?"committed":(result.uncertain?"unconfirmed":"")
            if(receipt){preview=null;reviewedSource="";clearSource()}
            if(result.uncertain)reviewBlocked=true
            error=allowed?(result.error||""):""
        }
        payload="";expectedPreview=null;completed()
    }
    function acknowledgeProfileRefresh(success){
        if(!reviewBlocked)return false
        if(!success){error="PROFILE_REFRESH_FAILED";return false}
        reviewBlocked=false;notice="";error="";preview=null;reviewedSource="";receipt=null
        clearSource();return true
    }

    Timer {id:startDeadline;interval:2000;onTriggered:{worker.running=false;root.finish({error:"SUBSCRIPTION_CLI_UNAVAILABLE",uncertain:root.operation==="apply"})}}
    Timer {id:deadline;interval:35000;onTriggered:{if(worker.running)worker.signal(9);root.finish({error:"SUBSCRIPTION_TIMEOUT",uncertain:root.operation==="apply"})}}
    Process {
        id:worker
        stdout:StdioCollector {id:output}
        onStarted:{
            startDeadline.stop()
            if(root.pending){write(root.payload);stdinEnabled=false}
        }
        onExited:function(code,status){
            if(!root.pending)return
            if(root.operation==="preview")root.finish(DTO.decodePreview(output.text,code,status))
            else{
                const decoded=DTO.decodeReceipt(output.text,code,status,root.expectedPreview)
                if(decoded.error&&["SUBSCRIPTION_PROCESS_FAILED","SUBSCRIPTION_TIMEOUT","INVALID_RESPONSE"].includes(decoded.error))decoded.uncertain=true
                root.finish(decoded)
            }
        }
    }
}
