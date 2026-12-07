import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons
import qs.Commons as Commons
import qs.Ui as Ui
import "Policy.js" as Policy

Rectangle {
    id: root
    required property var status
    property string mode:"tun"
    readonly property bool needsSetup:mode==="tun"&&(!status.installed||!!status.updateRequired)
    required property bool busy
    required property string operation
    required property string error
    required property bool canConnect
    required property string connectHint
    signal connectRequested()
    signal disconnectRequested()
    signal setupRequested()
    signal refreshRequested()
    readonly property string phase: Policy.state(status,busy,operation,error)
    readonly property color foreground: Commons.Color.popups.text
    readonly property bool dark: foreground.r+foreground.g+foreground.b>1.5
    readonly property color green: dark?"#8bd5b5":"#16694b"
    readonly property color red: dark?"#f4a6a6":"#ad3030"
    readonly property color amber: dark?"#f1cc86":"#86551b"
    readonly property color blue: dark?"#93c5fd":"#235ba1"
    readonly property color tone: phase==="active"?green:phase==="failed"?red:["connecting","disconnecting","setup"].includes(phase)?blue:phase==="missing"||phase==="unknown"?amber:foreground
    Layout.fillWidth:true
    implicitHeight: body.implicitHeight+28
    Component.onCompleted: console.log("RoxiProxy Whole Device modes v3 loaded")
    radius:12
    color:Qt.rgba(foreground.r,foreground.g,foreground.b,0.045)
    border.color:Qt.rgba(tone.r,tone.g,tone.b,0.25)
    ColumnLayout {
        id:body
        anchors.fill:parent
        anchors.margins:14
        spacing:10
        RowLayout {
            Layout.fillWidth:true
            Text {text:root.mode==="desktop"?qsTr("BROWSER & APPS"):qsTr("ENTIRE DEVICE");color:root.foreground;font.bold:true;font.pixelSize:11;opacity:0.65;Layout.fillWidth:true}
            Ui.Button {text:"";tooltipText:qsTr("Refresh status");iconText:"󰑐";bordered:true;foreground:root.foreground;enabled:!root.busy;onClicked:root.refreshRequested()}
        }
        Rectangle {
            Layout.alignment:Qt.AlignHCenter
            Layout.preferredWidth:64;Layout.preferredHeight:64;radius:32
            color:Qt.rgba(root.tone.r,root.tone.g,root.tone.b,0.10)
            border.width:2;border.color:Qt.rgba(root.tone.r,root.tone.g,root.tone.b,0.65)
            Text {anchors.centerIn:parent;text:"󰐥";font.family:Style.font.family;font.pixelSize:30;color:root.tone}
        }
        Text {
            Layout.fillWidth:true;horizontalAlignment:Text.AlignHCenter;font.bold:true;font.pixelSize:20;color:root.tone;wrapMode:Text.Wrap
            text:({"active":root.mode==="desktop"?qsTr("Desktop proxy active"):qsTr("Device routing active"),"inactive":qsTr("Disconnected"),"connecting":qsTr("Connecting…"),"disconnecting":qsTr("Disconnecting…"),"setup":qsTr("Installing support…"),"failed":qsTr("Attention required"),"missing":qsTr("Setup required"),"unknown":qsTr("Status unknown")})[root.phase]
        }
        Text {
            Layout.fillWidth:true;horizontalAlignment:Text.AlignHCenter;wrapMode:Text.Wrap;color:root.foreground;opacity:0.8
            text:root.phase==="active"?(root.mode==="desktop"?qsTr("Compatible apps use the proxy. Internet not verified."):qsTr("System routing active. Internet not verified.")):
                 root.phase==="connecting"?(root.mode==="desktop"?qsTr("Applying desktop proxy settings."):qsTr("Requesting administrator approval.")):
                 root.phase==="disconnecting"?qsTr("Waiting for the system service to stop."):
                 root.phase==="missing"?(root.mode==="desktop"?qsTr("Desktop proxy settings unavailable."):root.status.updateRequired?qsTr("Update TUN support to fix IPv6 compatibility."):qsTr("Install system connection support once.")):
                 root.phase==="unknown"?qsTr("Refresh to check system support and service status."):
                 root.phase==="failed"?qsTr("Review the error or refresh system status."):
                 qsTr("Choose a proxy, then connect.")
        }
        Controls.Button {
            id:primary
            objectName:"devicePrimary"
            Layout.fillWidth:true
            Layout.preferredHeight:46
            property bool disconnecting:root.status.serviceActive||root.status.interfaceUp
            property color ink:disconnecting?root.red:root.green
            text:root.busy?qsTr("Please wait…"):disconnecting?qsTr("Disconnect"):root.needsSetup?(root.status.updateRequired?qsTr("Update connection support"):qsTr("Set up device connection")):qsTr("Connect")
            enabled:!root.busy&&root.status.known===true&&(disconnecting||root.needsSetup||root.status.installed&&root.canConnect)
            contentItem:Text {
                text:primary.text
                font.bold:true;font.pixelSize:15
                horizontalAlignment:Text.AlignHCenter;verticalAlignment:Text.AlignVCenter
                color:primary.disconnecting?root.red:root.dark?"#12251c":"#ffffff"
                opacity:primary.enabled?1:0.5
            }
            background:Rectangle{
                radius:8
                color:primary.disconnecting?Qt.rgba(root.red.r,root.red.g,root.red.b,0.1):primary.down?Qt.darker(root.green,1.15):root.green
                border.width:primary.activeFocus?2:1
                border.color:primary.disconnecting?root.red:primary.activeFocus?root.foreground:root.green
                opacity:primary.enabled?1:0.35
            }
            onClicked:{
                if(disconnecting)root.disconnectRequested()
                else if(root.needsSetup)root.setupRequested()
                else root.connectRequested()
            }
        }
        Text {
            Layout.fillWidth:true;visible:!!root.connectHint&&!root.status.serviceActive&&!root.status.interfaceUp&&root.status.installed
            text:root.connectHint;color:root.amber;wrapMode:Text.Wrap;textFormat:Text.PlainText
        }
        Text {
            Layout.fillWidth:true;visible:!!root.error;text:root.error;color:root.red;wrapMode:Text.Wrap;textFormat:Text.PlainText
        }
        Rectangle {Layout.fillWidth:true;implicitHeight:1;color:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.12)}
        RowLayout {
            Layout.fillWidth:true
            Text {Layout.fillWidth:true;text:qsTr("Connection type");color:root.foreground;opacity:0.7}
            Text {text:root.mode==="desktop"?qsTr("Desktop proxy"):qsTr("Device tunnel");color:root.foreground}
        }
        RowLayout {
            Layout.fillWidth:true
            Text {Layout.fillWidth:true;text:root.mode==="desktop"?qsTr("Proxy settings"):qsTr("Device route");color:root.foreground;opacity:0.7}
            Text {text:root.status.known!==true?qsTr("Unknown"):root.status.interfaceUp?qsTr("Active"):qsTr("Inactive");color:root.status.interfaceUp?root.green:root.foreground}
        }
    }
}
