import QtQuick
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id:root
    property int step:0
    function fail(message){console.error("ROXI_FAIL "+message);Qt.quit()}
    NativeViews.ConnectionInventory {width:340;bridge:bridge}
    NativeHandlers.ConnectionBridge {
        id:bridge
        allowed:true
        onCompleted:{
            const expected=Quickshell.env("ROXI_CONNECTION_EXPECT")
            if(expected==="empty"){
                if(error||!checked||connections.length)root.fail("actual empty inventory")
                else {console.log("ROXI_PASS actual CLI/daemon empty lifecycle inventory");Qt.quit()}
                return
            }
            if(expected==="invalid"){
                if(error!=="INVALID_RESPONSE"||connections.length)root.fail("invalid readiness accepted")
                else {console.log("ROXI_PASS false readiness claim rejected");Qt.quit()}
                return
            }
            if(root.step===0){
                if(error||connections.length!==1||connections[0].route_verified) {root.fail("fixture inventory");return}
                const identity=connections[0].identity
                const stale=Object.assign({},identity,{revision:identity.revision+1})
                if(bridge.stop(identity,false)||bridge.stop(stale,true)){root.fail("stop fence");return}
                root.step=1
                Qt.callLater(()=>{if(!bridge.stop(identity,true))root.fail("consented stop")})
            }else if(root.step===1){
                if(!recheck||!busy||stopState!=="accepted"||stopError){root.fail("stop acknowledgment boundary");return}
                root.step=2
            }else{
                if(error||!checked||connections.length||stopState!=="no_longer_listed"){root.fail("independent recheck");return}
                allowed=false
                if(checked||connections.length||refresh())root.fail("stale inventory")
                else {console.log("ROXI_PASS consent, exact identity and independent stop recheck");Qt.quit()}
            }
        }
    }
    Component.onCompleted:if(!bridge.refresh()||bridge.refresh())root.fail("overlap")
    Timer {interval:40000;running:true;onTriggered:root.fail("deadline")}
}
