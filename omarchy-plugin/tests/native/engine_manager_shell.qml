import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Window
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id:root
    property int step:0
    property string screenshotDir:Quickshell.env("ROXI_TEST_SCREENSHOT_DIR")
    function fail(message){console.error("ROXI_FAIL "+message);Qt.quit()}
    NativeHandlers.EngineBridge {
        id:bridge
        onCompleted:{
            if(root.step===0){
                if(catalogError||engines.length!==9)return root.fail("catalog "+catalogError)
                const x=engines.find(e=>e.id==="xray")
                const sing=engines.find(e=>e.id==="sing-box")
                if(sing.plan?.state!=="available_verified"||x.plan?.state!=="available_verified")
                    return root.fail("verified plan absent "+JSON.stringify(sing))
                if(bridge.install("sing-box",false)||bridge.install("wireguard",true))return root.fail("consent or unsupported bypass")
                bridge.blocked=true
                if(bridge.install("sing-box",true)||bridge.refresh())return root.fail("external busy bypass")
                bridge.blocked=false
                view.filter="xray"
                if(view.filtered.length!==1||view.columns!==2)return root.fail("filter or responsive columns")
                view.filter=""
                view.statusFilter="available"
                if(view.filtered.length!==2)return root.fail("available filter")
                view.statusFilter="all"
                view.selectedId="sing-box";view.confirming=true
                view.confirming=false
                if(bridge.busy)return root.fail("cancel initiated command")
                root.step=1
                Qt.callLater(()=>{
                    if(!bridge.install("sing-box",true)||bridge.install("xray",true)||bridge.refresh())
                        root.fail("installation serialization")
                })
            } else if(root.step===1&&kind==="install"){
                if(!bridge.busy||outcome!=="verifying_status"||bridge.refresh())return root.fail("operation verification gap")
                root.step=2
            } else if(root.step===2&&kind==="catalog"){
                const sing=engines.find(e=>e.id==="sing-box")
                if(outcome!=="confirmed"||sing.plan?.state!=="installed_verified"||sing.plan.runnable
                    ||JSON.stringify(phases)!==JSON.stringify(["verifying","installing","installed"])
                    ||logs[logs.length-1].code!=="ENGINE_FILES_CONFIRMED")
                    return root.fail("independent engine confirmation "+outcome+" "+JSON.stringify(logs))
                if(bridge.install("sing-box",true))return root.fail("duplicate install offered")
                console.log("ROXI_PASS actual signed Engine Manager install, refreshed version and no activation")
                view.selectedId=""
                root.step=3
                capture.start()
            }
        }
    }
    Window {
        id:window
        width:520;height:780;visible:true;color:"#141819"
        Rectangle {anchors.fill:parent;color:"#141819"}
        Controls.ScrollView {
            id:scroll
            anchors.fill:parent
            anchors.margins:12
            contentWidth:availableWidth;contentHeight:view.implicitHeight
            clip:true
            NativeViews.EngineManager {id:view;width:scroll.availableWidth;bridge:bridge}
        }
    }
    Timer {
        id:capture
        interval:500
        onTriggered:{
            if(root.step===3){
                if(view.columns!==2)return root.fail("wide layout")
                if(!window.contentItem.grabToImage(result=>{
                    if(!result.saveToFile(root.screenshotDir+"/engines-wide.png"))return root.fail("wide screenshot")
                    window.width=320
                    root.step=4
                    capture.start()
                }))root.fail("wide capture")
            }else if(root.step===4){
                if(view.columns!==1)return root.fail("narrow layout")
                if(!window.contentItem.grabToImage(result=>{
                    if(!result.saveToFile(root.screenshotDir+"/engines-narrow.png"))return root.fail("narrow screenshot")
                    console.log("ROXI_PASS actual responsive Engine Manager renders")
                    Qt.quit()
                }))root.fail("narrow capture")
            }
        }
    }
    Component.onCompleted: bridge.refresh()
    Timer {interval:60000;running:true;onTriggered:root.fail("deadline")}
}
