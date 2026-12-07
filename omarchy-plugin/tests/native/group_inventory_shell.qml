import QtQuick
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews
ShellRoot {
    id:root
    property int step:0
    function fail(message){console.error("ROXI_FAIL "+message);Qt.quit()}
    NativeViews.GroupInventory {width:340;bridge:inventory}
    NativeHandlers.GroupInventoryBridge {
        id:inventory
        allowed:true
        onCompleted:{
            const expected=Quickshell.env("ROXI_GROUP_EXPECT")
            if(expected==="missing"||expected==="old"||expected==="invalid"){
                const code=expected==="missing"?"PROVIDER_STORAGE_ERROR":expected==="old"?"PROVIDER_SCHEMA_UNSUPPORTED":"INVALID_RESPONSE"
                if(error!==code||groups.length||!checked)root.fail("inventory gate: "+error)
                else{console.log("ROXI_PASS "+expected+" group inventory rejected");Qt.quit()}
                return
            }
            if(root.step===0){
                if(error||groups.length!==10||nextAfter!==groups[9].id){root.fail("first page "+error);return}
                root.step=1
                Qt.callLater(()=>{if(!inventory.load(inventory.nextAfter))root.fail("next page request")})
            }else{
                if(error||groups.length!==1||nextAfter!==null){root.fail("second page");return}
                allowed=false
                if(groups.length||checked||load(null))root.fail("stale inventory")
                else{console.log("ROXI_PASS actual CLI group pagination and invalidation");Qt.quit()}
            }
        }
    }
    Component.onCompleted:if(!inventory.load(null)||inventory.load(null))root.fail("overlap")
    Timer {interval:20000;running:true;onTriggered:root.fail("deadline")}
}
