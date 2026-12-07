import QtQuick
import QtQuick.Layouts
import Quickshell
import "whole-device" as Device
import "whole-device/Policy.js" as Policy

ShellRoot {
    id:root
    property int calls:0
    property var idle:({known:true,active:false,installed:true,serviceActive:false,interfaceUp:false,serviceState:"inactive"})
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
        onConnectRequested:root.calls++
        onDisconnectRequested:root.calls++
        onSetupRequested:root.calls++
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
            check(card.phase==="inactive","inactive state")
            card.status=Object.assign({},root.idle,{serviceActive:true,serviceState:"active"})
            check(card.phase==="failed","active service missing interface")
            card.status=Object.assign({},card.status,{active:true,interfaceUp:true})
            check(card.phase==="active","active link state")
            card.status=Object.assign({},card.status,{known:false})
            check(card.phase==="unknown","unknown status not active")
            card.status=root.idle
            card.busy=true;card.operation="tun-on"
            check(card.phase==="connecting","connecting")
            card.operation="tun-off"
            check(card.phase==="disconnecting","disconnecting")
            card.busy=false;card.operation=""
            card.error="Administrator approval cancelled"
            check(card.phase==="failed","failure visible")
            card.error=""
            card.status=Object.assign({},root.idle,{installed:false})
            check(card.phase==="missing","setup required")
            check(card.implicitHeight>200 && card.implicitHeight<700,"compact card height")
            console.log("ROXI_PASS whole device card and automatic selection")
        }catch(e){console.error("ROXI_FAIL "+e)}
        Qt.quit()
    })
}
