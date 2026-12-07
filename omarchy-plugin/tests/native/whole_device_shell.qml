import QtQuick
import QtQuick.Layouts
import Quickshell
import "whole-device" as Device
import "whole-device/Policy.js" as Policy

ShellRoot {
    id:root
    property int calls:0
    property string lastAction:""
    property var idle:({known:true,active:false,installed:true,serviceActive:false,interfaceUp:false,serviceState:"inactive"})
    Device.ModePicker {
        id:picker
        width:520
        mode:"desktop"
        locked:false
        onModeRequested:function(mode){picker.mode=mode}
    }
    Device.StatusCard {
        id:card
        width:320
        height:implicitHeight
        status:root.idle
        busy:false
        operation:""
        error:""
        canConnect:true
        connectHint:""
        onConnectRequested:{root.calls++;root.lastAction="connect"}
        onDisconnectRequested:{root.calls++;root.lastAction="disconnect"}
        onSetupRequested:{root.calls++;root.lastAction="setup"}
    }
    function check(condition,message) {
        if(!condition)throw new Error(message)
    }
    Component.onCompleted:Qt.callLater(()=>{
        try{
            const a={id:"a"},b={id:"b"},c={id:"c"}
            const saved={a:{success:true,checked_at:990,latency_ms:25},b:{success:true,checked_at:990,latency_ms:5},c:{success:true,checked_at:600,latency_ms:1}}
            check(Policy.best([a,b,c],saved,{},1000).id==="b","fresh lowest latency")
            check(Policy.best([a,b,c],saved,{b:[{success:false,checked_at:999}]},1000).id==="a","latest failure")
            check(Policy.best([c],saved,{},1000)===null,"stale excluded")
            check(Policy.best([a],saved,{},800)===null,"future excluded")
            check(picker.implicitHeight>80 && picker.implicitHeight<220,"compact mode picker")
            picker.mode="tun";picker.locked=true
            check(picker.mode==="tun"&&picker.locked,"selected and locked mode")
            check(card.phase==="inactive","inactive state")
            const power=card.children[0].children.find(child=>child.objectName==="devicePrimary")
            check(power!==undefined && power.enabled && power.text==="Connect","single power control")
            power.click()
            check(root.calls===1&&root.lastAction==="connect","connect signal")
            card.canConnect=false
            check(!power.enabled,"unavailable connection disabled")
            card.canConnect=true
            card.mode="desktop"
            card.busy=true;card.operation="desktop-on"
            check(card.phase==="connecting","desktop connect")
            card.operation="desktop-off"
            check(card.phase==="disconnecting","desktop disconnect")
            card.mode="tun";card.busy=false;card.operation=""
            card.status=Object.assign({},root.idle,{updateRequired:true})
            check(card.needsSetup&&card.phase==="missing","required compatibility update")
            card.status=root.idle
            card.status=Object.assign({},root.idle,{serviceActive:true,serviceState:"active"})
            check(card.phase==="failed","active service missing interface")
            card.status=Object.assign({},card.status,{active:true,interfaceUp:true})
            check(card.phase==="active","active link state")
            check(power.enabled&&power.text==="Disconnect","disconnect control")
            power.click()
            check(root.calls===2&&root.lastAction==="disconnect","disconnect signal")
            card.status=Object.assign({},card.status,{known:false})
            check(card.phase==="unknown","unknown status not active")
            card.status=root.idle
            card.busy=true;card.operation="tun-on"
            check(card.phase==="connecting"&&!power.enabled,"connecting prevents duplicate action")
            card.operation="tun-off"
            check(card.phase==="disconnecting","disconnecting")
            card.busy=false;card.operation=""
            card.error="Administrator approval cancelled"
            check(card.phase==="failed","failure visible")
            card.error=""
            card.status=Object.assign({},root.idle,{installed:false})
            check(card.phase==="missing","setup required")
            check(power.enabled&&power.text==="Set up","setup control")
            power.click()
            check(root.calls===3&&root.lastAction==="setup","setup signal")
            check(card.implicitHeight>200 && card.implicitHeight<700,"compact card height")
            console.log("ROXI_PASS whole device card and automatic selection")
        }catch(e){console.error("ROXI_FAIL "+e)}
        Qt.quit()
    })
}
