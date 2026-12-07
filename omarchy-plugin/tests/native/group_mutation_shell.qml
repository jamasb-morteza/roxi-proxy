import QtQuick
import Quickshell
import "native/handlers" as H
import "native/views" as V
import "native/dto/GroupInventory.js" as DTO
ShellRoot {
    id:root
    property int step:0
    property string pid:Quickshell.env("ROXI_TEST_PROFILE")
    property var selected:null
    function fail(message){console.error("ROXI_FAIL "+message);Qt.quit()}
    function require(condition,message){if(!condition)throw new Error(message)}
    V.GroupInventory {width:340;bridge:inventory;profileBridge:profiles}
    H.ProfileInventoryBridge {id:profiles;allowed:true}
    H.GroupInventoryBridge {
        id:inventory
        allowed:true
        onCompleted:{
            try {
                if(operation!=="list"){
                    require(notice==="accepted"&&!mutationError&&recheck&&busy,"mutation acknowledgment")
                    return
                }
                require(checked&&!error,"list result")
                if(root.step===0){
                    require(groups.length===0,"initial empty")
                    require(!mutate("create",{label:"QA group"},false),"consent required")
                    require(!mutate("create",{label:"\n"},true),"invalid label")
                    root.step=1
                    Qt.callLater(()=>{if(!mutate("create",{label:"QA group"},true))root.fail("create")})
                }else if(root.step===1){
                    require(groups.length===1&&groups[0].revision===1&&groups[0].label==="QA group","created row")
                    root.selected=groups[0]
                    root.step=2
                    Qt.callLater(()=>{if(!mutate("rename",{id:root.selected.id,revision:1,label:"Renamed QA"},true))root.fail("rename")})
                }else if(root.step===2){
                    require(groups[0].label==="Renamed QA"&&groups[0].revision===2,"rename row")
                    require(!mutate("delete",{id:groups[0].id,revision:1},true),"stale revision")
                    require(!mutate("replace-members",{id:groups[0].id,revision:2,members:[root.pid,root.pid]},true),"duplicate membership")
                    root.selected=groups[0]
                    root.step=3
                    Qt.callLater(()=>{if(!mutate("replace-members",{id:root.selected.id,revision:2,members:[root.pid]},true))root.fail("members")})
                }else if(root.step===3){
                    require(groups[0].revision===3&&groups[0].members.length===1&&groups[0].members[0]===root.pid,"member row")
                    root.selected=groups[0]
                    root.step=4
                    Qt.callLater(()=>{if(!mutate("delete",{id:root.selected.id,revision:3},true))root.fail("delete")})
                }else{
                    require(groups.length===0,"deleted group")
                    require(!DTO.validMutation("create",{label:"é".repeat(81)}),"UTF8 limit")
                    require(DTO.decodeMutation(JSON.stringify({schema_version:1,ok:true,data:{id:"1".repeat(32),revision:1,state:"deleted"}}),0,0,"delete",{id:"2".repeat(32),revision:1}).error==="INVALID_RESPONSE","wrong acknowledgment identity")
                    console.log("ROXI_PASS real group create rename membership delete with consent and stale gates")
                    Qt.quit()
                }
            }catch(e){root.fail(e.message)}
        }
    }
    Component.onCompleted:if(!inventory.load(null))root.fail("initial load")
    Timer {interval:30000;running:true;onTriggered:root.fail("deadline")}
}
