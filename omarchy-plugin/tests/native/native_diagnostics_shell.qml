import QtQuick
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id:root
    property int step:0
    property var startRequest:({instance_id:"11111111111111111111111111111111",profile_id:"11111111111111111111111111111111",revision:7,target:{host:"fixture.test",port:443}})
    function fail(message){console.error("ROXI_FAIL "+message);Qt.quit()}
    NativeHandlers.ProfileInventoryBridge {id:profiles;allowed:true}
    NativeViews.NativeDiagnostics {width:340;bridge:diagnostic;profileBridge:profiles}
    NativeHandlers.NativeDiagnosticBridge {
        id:diagnostic
        allowed:true
        onCompleted:{
            const expected=Quickshell.env("ROXI_DIAGNOSTIC_EXPECT")
            if(expected==="empty"){
                if(error||!checked||sessions.length)root.fail("actual empty inventory")
                else {console.log("ROXI_PASS actual CLI/daemon empty diagnostics");Qt.quit()}
                return
            }
            if(expected==="invalid"){
                if(error!=="INVALID_RESPONSE"||sessions.length)root.fail("false readiness accepted")
                else {console.log("ROXI_PASS false readiness rejected");Qt.quit()}
                return
            }
            if(root.step===0){
                if(error||!checked||sessions.length) {root.fail("initial inventory");return}
                if(start(root.startRequest,false)){root.fail("start consent");return}
                root.step=1
                Qt.callLater(()=>{if(!start(root.startRequest,true))root.fail("start request")})
            }else if(root.step===1){
                if(notice!=="start_accepted"||mutationError||!recheck||!busy){root.fail("start ack");return}
                root.step=2
            }else if(root.step===2){
                if(error||sessions.length!==1||sessions[0].health!=="unchecked"||sessions[0].route_authorized){root.fail("prepared state");return}
                const identity=sessions[0].identity
                if(mutate("probe",identity,false)||mutate("probe",Object.assign({},identity,{revision:8}),true)){root.fail("probe gates");return}
                root.step=3
                Qt.callLater(()=>{if(!mutate("probe",identity,true))root.fail("probe request")})
            }else if(root.step===3){
                if(notice!=="probe_accepted"||mutationError||!recheck){root.fail("probe ack");return}
                root.step=4
            }else if(root.step===4){
                if(error||sessions.length!==1||sessions[0].health!=="passed"||sessions[0].status!==204||sessions[0].route_authorized){root.fail("observation");return}
                const identity=sessions[0].identity
                root.step=5
                Qt.callLater(()=>{if(!mutate("stop",identity,true))root.fail("stop request")})
            }else if(root.step===5){
                if(notice!=="stop_accepted"||mutationError||!recheck){root.fail("stop ack");return}
                root.step=6
            }else{
                if(error||!checked||sessions.length){root.fail("stop recheck");return}
                allowed=false
                if(checked||sessions.length||refresh())root.fail("stale inventory")
                else {console.log("ROXI_PASS explicit consent, exact start/probe/stop, independent rechecks");Qt.quit()}
            }
        }
    }
    Component.onCompleted:if(!diagnostic.refresh()||diagnostic.refresh())root.fail("overlap")
    Timer {interval:40000;running:true;onTriggered:root.fail("deadline")}
}
