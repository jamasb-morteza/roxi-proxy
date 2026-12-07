import QtQuick
import Quickshell
import "native/handlers" as H
import "native/views" as V
import "native/dto/MetadataImport.js" as DTO
ShellRoot {
    id:root
    property int step:0
    property string input:Quickshell.env("ROXI_TEST_BATCH")
    function fail(message){console.error("ROXI_FAIL "+message);Qt.quit()}
    function require(condition,message){if(!condition)throw new Error(message)}
    V.MetadataImport {width:340;bridge:importer;expanded:true}
    H.MetadataImportBridge {
        id:importer
        allowed:true
        onCompleted:{
            try{
                require(!error,"operation "+operation+": "+error)
                if(root.step===0){
                    require(operation==="preview"&&preview&&preview.rows.length===3&&preview.rows[0].state==="similar_metadata"&&preview.rows[1].state==="new_metadata"&&preview.rows[2].state==="repeated_metadata","preview rows")
                    require(!apply(root.input,false),"consent gate")
                    const changed=JSON.parse(root.input);changed.profiles[1].label="Changed"
                    require(!apply(JSON.stringify(changed),true),"changed input gate")
                    require(DTO.decodeReceipt(JSON.stringify({schema_version:1,ok:true,data:{schema_version:1,inserted:[],skipped_similar:1,skipped_repeated:1,runtime_ready:false}}),0,0,preview).error==="INVALID_RESPONSE","forged receipt")
                    root.step=1
                    Qt.callLater(()=>{if(!apply(root.input,true))root.fail("apply")})
                }else if(root.step===1){
                    require(receipt&&receipt.inserted.length===1&&receipt.inserted[0].index===1&&notice==="committed","receipt")
                    require(!canApply,"review consumed")
                    root.step=2
                    Qt.callLater(()=>{if(!review(root.input))root.fail("re-preview")})
                }else{
                    require(preview&&preview.rows.every(r=>r.state!=="new_metadata")&&!canApply,"reimport has no new metadata")
                    allowed=false
                    require(!preview&&!canApply&&!review(root.input),"withdrawal clears review")
                    console.log("ROXI_PASS actual metadata preview and reviewed import lifecycle")
                    Qt.quit()
                }
            }catch(e){root.fail(e.message)}
        }
    }
    Component.onCompleted:Qt.callLater(()=>{
        try{
            require(!importer.review("{}"),"invalid input gate")
            require(!importer.review("x".repeat(65537)),"size gate")
            require(DTO.bounded(root.input)!==null,"valid metadata input")
            require(importer.review(root.input),"valid review")
            require(!importer.review(root.input),"overlap gate")
        }catch(e){root.fail(e.message)}
    })
    Timer {interval:20000;running:true;onTriggered:root.fail("deadline")}
}
