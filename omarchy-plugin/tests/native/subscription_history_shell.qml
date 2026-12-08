import QtQuick
import Quickshell
import "native/handlers" as H
import "native/views" as V
import "native/dto/SubscriptionInventory.js" as DTO
ShellRoot {
    id:root
    property int step:0
    property string source:Quickshell.env("ROXI_TEST_SOURCE")
    property string mode:Quickshell.env("ROXI_TEST_MODE")
    function fail(message){console.error("ROXI_FAIL "+message);Qt.quit()}
    function require(condition,message){if(!condition)throw new Error(message)}
    V.SubscriptionInventory {width:340;bridge:inventory;expanded:true}
    H.SubscriptionInventoryBridge {
        id:inventory
        allowed:true
        onCompleted:{
            try{
                require(!error,"inventory "+error)
                if(root.step===0){
                    require(operation==="list"&&subscriptions.length===1&&subscriptions[0].id===root.source,"source identity")
                    require(!loadHistory("0".repeat(32),null),"unknown source")
                    root.step=1
                    Qt.callLater(()=>{if(!loadHistory(root.source,null))root.fail("history request")})
                }else if(root.mode==="v3"){
                    require(historyError==="PROVIDER_SCHEMA_UNSUPPORTED"&&history===null,"old schema gate")
                    console.log("ROXI_PASS v3 history refusal without migration");Qt.quit()
                }else if(root.step===1){
                    require(!historyError&&history.attempts.length===10&&history.next_before!==null,"history page")
                    require(history.last_success_at_ms!==null&&history.last_failure_at_ms!==null,"last outcomes")
                    require(history.attempts[0].error_code==="PROFILE_CONFLICT","observed failed attempt")
                    const wrong=JSON.parse(JSON.stringify(history))
                    wrong.subscription_id="0".repeat(32)
                    require(DTO.decode(JSON.stringify({schema_version:1,ok:true,data:wrong}),0,0,"history",root.source,null).error==="INVALID_RESPONSE","wrong source")
                    root.step=2
                    Qt.callLater(()=>{if(!loadHistory(root.source,history.next_before))root.fail("older request")})
                }else{
                    require(!historyError&&history.attempts.length===2&&history.next_before===null,"older page")
                    allowed=false
                    require(!history&&!subscriptions.length&&!checked&&!load(null),"withdrawal clears data")
                    console.log("ROXI_PASS actual local history pagination and outcome timestamps");Qt.quit()
                }
            }catch(e){root.fail(e.message)}
        }
    }
    Component.onCompleted:Qt.callLater(()=>{if(!inventory.load(null)||inventory.load(null))root.fail("overlap")})
    Timer {interval:20000;running:true;onTriggered:root.fail("deadline")}
}
