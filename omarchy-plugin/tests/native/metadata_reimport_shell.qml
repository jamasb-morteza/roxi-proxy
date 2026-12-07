import QtQuick
import Quickshell
import "native/handlers" as H
import "native/views" as V
import "native/dto/MetadataReimport.js" as DTO
ShellRoot {
    id:root
    property int step:0
    property string input:Quickshell.env("ROXI_TEST_BATCH")
    function fail(message){console.error("ROXI_FAIL "+message);Qt.quit()}
    function require(condition,message){if(!condition)throw new Error(message)}
    V.MetadataImport {width:340;bridge:importer;expanded:true}
    H.MetadataImportBridge {
        id:importer
        mode:"reimport"
        allowed:true
        onCompleted:{
            try{
                require(!error,"operation "+operation+": "+error)
                const original=JSON.parse(root.input)
                if(root.step===0){
                    require(operation==="preview"&&preview&&preview.rows.length===2&&preview.rows[0].changed&&!preview.rows[0].endpoint_changed&&!preview.rows[1].changed,"preview rows")
                    require(!apply(root.input,false),"consent gate")
                    const changed=JSON.parse(root.input);changed.updates[0].spec.label="Different"
                    require(!apply(JSON.stringify(changed),true),"changed input gate")
                    const forged={schema_version:1,ok:true,data:{schema_version:1,updated:[{index:0,id:original.updates[1].id,revision:2}],unchanged:1,runtime_ready:false}}
                    require(DTO.decodeReceipt(JSON.stringify(forged),0,0,preview).error==="INVALID_RESPONSE","wrong receipt identity")
                    root.step=1
                    Qt.callLater(()=>{if(!apply(root.input,true))root.fail("apply")})
                }else if(root.step===1){
                    require(receipt&&receipt.updated.length===1&&receipt.updated[0].id===original.updates[0].id&&receipt.updated[0].revision===2&&receipt.unchanged===1&&notice==="committed","receipt")
                    require(!canApply,"review consumed")
                    original.updates[0].expected_revision=2
                    root.input=JSON.stringify(original)
                    root.step=2
                    Qt.callLater(()=>{if(!review(root.input))root.fail("re-preview")})
                }else{
                    require(preview&&preview.rows.every(r=>!r.changed)&&!canApply,"no changes")
                    allowed=false
                    require(!preview&&!canApply&&!review(root.input),"withdrawal clears review")
                    console.log("ROXI_PASS actual reimport UI preserves identity and no-op revision")
                    Qt.quit()
                }
            }catch(e){root.fail(e.message)}
        }
    }
    Component.onCompleted:Qt.callLater(()=>{
        try{
            const invalid=JSON.parse(root.input)
            invalid.updates[1].id=invalid.updates[0].id
            require(!importer.review(JSON.stringify(invalid)),"duplicate target gate")
            invalid.updates[1].id="1".repeat(32)
            invalid.updates[1].expected_revision=0
            require(!importer.review(JSON.stringify(invalid)),"invalid revision gate")
            require(importer.review(root.input),"review")
            require(!importer.review(root.input),"overlap")
        }catch(e){root.fail(e.message)}
    })
    Timer {interval:20000;running:true;onTriggered:root.fail("deadline")}
}
