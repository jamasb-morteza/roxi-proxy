import QtQuick
import Quickshell
import "native/handlers" as H
import "native/views" as V
import "native/dto/SubscriptionImport.js" as DTO

ShellRoot {
    id:root
    property int step:0
    property string source:Quickshell.env("ROXI_TEST_SUBSCRIPTION")??""
    property string key:Quickshell.env("ROXI_TEST_KEY")??""
    function fail(message){console.error("ROXI_FAIL "+message);Qt.quit()}
    function require(condition,message){if(!condition)throw new Error(message)}

    H.ProfileInventoryBridge {id:profiles;allowed:true}
    H.SubscriptionImportBridge {
        id:importer
        allowed:true
        onCompleted:{
            try{
                if(root.step===0){
                    require(operation==="preview"&&preview&&preview.rows.length===2,"preview result")
                    require(preview.rows[0].state==="added"&&preview.rows[1].state==="repeated","duplicate review rows")
                    require(preview.rows[0].label==="<img src=x>","markup-shaped label fixture")
                    const sanitized=JSON.stringify(preview)
                    require(!sanitized.includes("f7af8e27-47c3-4f89-847b-9ecfaeb2a462")&&!sanitized.includes(root.key),"preview exposed credentials")
                    const forged=JSON.parse(sanitized);forged.rows[0].uuid="secret"
                    require(DTO.decodePreview(JSON.stringify({schema_version:1,ok:true,data:forged,error:null}),0,0).error==="INVALID_RESPONSE","forged preview")
                    require(!panel.applyImport(),"consent gate")
                    root.step=1
                    Qt.callLater(()=>{panel.confirmed=true;if(!panel.applyImport())root.fail("apply action")})
                }else{
                    require(operation==="apply"&&receipt&&receipt.imported.length===1&&receipt.skipped_repeated===1,"apply receipt")
                    require(receipt.runtime_ready===false&&notice==="committed","no fake runtime readiness")
                    require(panel.sourceText==="","source was retained after apply")
                    require(DTO.decodeReceipt(JSON.stringify({schema_version:1,ok:true,data:{schema_version:1,imported:[],skipped_repeated:0,runtime_ready:false},error:null}),0,0,{rows:[{index:0,state:"added"}]}).error==="INVALID_RESPONSE","forged receipt")
                    allowed=false
                    require(!canApply&&!preview,"permission withdrawal cleared review")
                    console.log("ROXI_PASS actual QML VLESS subscription preview and apply lifecycle")
                    Qt.quit()
                }
            }catch(error){root.fail(error.message)}
        }
    }
    V.SubscriptionImport {id:panel;width:380;bridge:importer;profileBridge:profiles;expanded:true;sourceText:root.source}
    Component.onCompleted:Qt.callLater(()=>{
        try{
            require(!DTO.sourceWithinLimit("x".repeat(1024*1024+1)),"oversize source gate")
            require(!DTO.sourceWithinLimit("\uD800"),"invalid unicode source gate")
            require(DTO.sourceWithinLimit(root.source),"source fixture bound")
            require(!importer.previewImport(""),"empty input gate")
            require(importer.previewImport(root.source),"preview action")
            require(!importer.previewImport(root.source),"overlap gate")
        }catch(error){root.fail(error.message)}
    })
    Timer {interval:30000;running:true;onTriggered:root.fail("deadline")}
}
