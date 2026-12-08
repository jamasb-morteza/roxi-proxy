import QtQuick
import Quickshell
import "native/handlers" as H
import "native/views" as V
import "native/dto/ApplicationPreflight.js" as DTO
ShellRoot {
    id:root
    property int step:0
    property var profiles:JSON.parse(Quickshell.env("ROXI_TEST_PROFILES"))
    property var req:null
    property var reviewed:null
    function fail(message){console.error("ROXI_FAIL "+message);Qt.quit()}
    function require(condition,message){if(!condition)throw new Error(message)}
    function request(index,alternative){
        const a=preflight.apps[0],p=profiles[index]
        return {application_id:a.id,application_revision:a.revision,profile_id:p.id,profile_revision:p.revision,profile_label:p.label,protocol:p.protocol,host:"fixture.invalid",port:443,timeout_ms:5000,alternative:alternative}
    }
    QtObject {id:inventory;property var profiles:root.profiles}
    V.ApplicationPreflight {width:340;bridge:preflight;profileBridge:inventory;expanded:true}
    H.ApplicationPreflightBridge {
        id:preflight
        allowed:true
        onCompleted:{
            try{
                require(!error,"operation "+operation+" "+error)
                if(root.step===0){
                    require(apps.length===1&&apps[0].revision===2&&nextAfter===null,"saved apps")
                    root.req=root.request(0,false)
                    root.step=1
                    Qt.callLater(()=>{if(!preview(root.req))root.fail("preview")})
                }else if(root.step===1){
                    require(review&&review.effective_source==="application"&&review.selection==="effective_policy","review")
                    require(!apply(root.req,false),"consent")
                    require(!apply(root.request(1,true),true),"changed selection")
                    root.reviewed=JSON.parse(JSON.stringify(review))
                    root.step=2
                    Qt.callLater(()=>{if(!apply(root.req,true))root.fail("apply")})
                }else if(root.step===2){
                    require(result&&result.state==="probe_failed"&&result.error_code==="PROXY_REJECTED"&&!result.execution_authorized&&!result.direct_fallback,"actual primary failure")
                    require(!review&&!apply(root.req,true),"review consumed")
                    const forged=JSON.parse(JSON.stringify(result))
                    forged.execution_authorized=true
                    require(DTO.decode(JSON.stringify({schema_version:1,ok:true,data:forged}),0,0,"preflight",root.req,root.reviewed).error==="INVALID_RESPONSE","forged authorization")
                    root.req=root.request(1,true)
                    root.step=3
                    Qt.callLater(()=>{if(!preview(root.req))root.fail("alternative preview")})
                }else if(root.step===3){
                    require(review&&review.selection==="explicit_alternative"&&review.effective_policy.profile_id===root.profiles[0].id,"alternative review")
                    invalidate()
                    require(!apply(root.req,true),"withdrawn review")
                    root.step=4
                    Qt.callLater(()=>{if(!preview(root.req))root.fail("new alternative review")})
                }else if(root.step===4){
                    root.step=5
                    Qt.callLater(()=>{if(!apply(root.req,true))root.fail("alternative apply")})
                }else{
                    require(result&&result.state==="probe_failed"&&result.review.profile_id===root.profiles[1].id&&result.review.effective_policy.profile_id===root.profiles[0].id,"alternative result")
                    allowed=false
                    require(!review&&!result&&!apps.length&&!preview(root.req),"permission withdrawal")
                    console.log("ROXI_PASS actual CLI/QML reviewed application preflight and alternative failure");Qt.quit()
                }
            }catch(e){root.fail(e.message)}
        }
    }
    Component.onCompleted:Qt.callLater(()=>{if(!preflight.load(null)||preflight.load(null))root.fail("initial load")})
    Timer {interval:20000;running:true;onTriggered:root.fail("deadline")}
}
