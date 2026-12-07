import QtQuick
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews
import "native/dto/ProfileInventory.js" as Inventory

ShellRoot {
    id:root
    property int step:0
    NativeViews.ProfileInventory {width:340;bridge:inventory}
    NativeHandlers.ProfileInventoryBridge {
        id:inventory
        allowed:true
        onCompleted:{
            const expected=Quickshell.env("ROXI_PROFILE_EXPECT")
            if(expected==="missing"){
                if(error!=="PROFILE_STORE_UNAVAILABLE"||profiles.length!==0||!checked)
                    console.error("ROXI_FAIL missing store")
                else console.log("ROXI_PASS actual CLI/daemon missing store")
                Qt.quit()
                return
            }
            if(expected==="invalid"){
                if(error!=="INVALID_RESPONSE"||profiles.length!==0)console.error("ROXI_FAIL invalid metadata accepted")
                else console.log("ROXI_PASS malformed metadata rejected")
                Qt.quit();return
            }
            if(root.step===0){
                if(error||profiles.length!==25||nextAfter!==profiles[24].id){
                    console.error("ROXI_FAIL first page "+error);Qt.quit();return
                }
                root.step=1
                Qt.callLater(()=>{if(!inventory.load(inventory.nextAfter)){console.error("ROXI_FAIL next page");Qt.quit()}})
            }else{
                if(error||profiles.length!==1||nextAfter!==null){console.error("ROXI_FAIL second page");Qt.quit();return}
                allowed=false
                if(profiles.length!==0||checked||load(null))console.error("ROXI_FAIL stale inventory")
                else console.log("ROXI_PASS paginated metadata and invalidation")
                Qt.quit()
            }
        }
    }
    Component.onCompleted:{
        if(!inventory.load(null)||inventory.load(null)){console.error("ROXI_FAIL request gate");Qt.quit()}
    }
    Timer {interval:40000;running:true;onTriggered:{console.error("ROXI_FAIL deadline");Qt.quit()}}
}
