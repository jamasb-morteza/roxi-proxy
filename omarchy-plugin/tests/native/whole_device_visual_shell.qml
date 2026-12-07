import QtQuick
import QtQuick.Window
import Quickshell
import "whole-device" as Device

ShellRoot {
    id:root
    property int testWidth:Number(Quickshell.env("ROXI_TEST_WIDTH"))
    property string output:Quickshell.env("ROXI_TEST_SCREENSHOT")
    Window {
        visible:true
        width:root.testWidth
        height:Math.ceil(card.implicitHeight+24)
        color:"#141819"
        Device.StatusCard {
            id:card
            x:12;y:12
            width:parent.width-24
            height:implicitHeight
            status:({known:true,active:false,installed:true,serviceActive:false,interfaceUp:false,serviceState:"inactive"})
            busy:false
            operation:""
            error:""
            canConnect:true
            connectHint:""
        }
    }
    Timer {
        interval:250;running:true
        onTriggered:card.grabToImage(result=>{
            if(result.saveToFile(root.output))console.log("ROXI_PASS rendered Whole Device card")
            else console.error("ROXI_FAIL screenshot")
            Qt.quit()
        })
    }
}
