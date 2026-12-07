import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui as Ui
import "Policy.js" as Policy

Rectangle {
    id: root
    required property var status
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
    implicitHeight: body.implicitHeight+32
    radius:14
    color:Qt.rgba(foreground.r,foreground.g,foreground.b,0.045)
    border.color:Qt.rgba(tone.r,tone.g,tone.b,0.25)
    ColumnLayout {
        id:body
        anchors.fill:parent
        anchors.margins:16
        spacing:10
        RowLayout {
            Layout.fillWidth:true
            Text {text:qsTr("WHOLE DEVICE");color:root.foreground;font.bold:true;font.pixelSize:11;opacity:0.65;Layout.fillWidth:true}
            Ui.Button {text:qsTr("Refresh");iconText:"󰑐";bordered:true;foreground:root.foreground;enabled:!root.busy;onClicked:root.refreshRequested()}
        }
        Rectangle {
            Layout.alignment:Qt.AlignHCenter
            Layout.preferredWidth:76;Layout.preferredHeight:76;radius:38
            color:Qt.rgba(root.tone.r,root.tone.g,root.tone.b,0.10)
            border.width:2;border.color:Qt.rgba(root.tone.r,root.tone.g,root.tone.b,0.65)
            Text {anchors.centerIn:parent;text:"󰐥";font.family:Style.font.family;font.pixelSize:35;color:root.tone}
        }
        Text {
            Layout.fillWidth:true;horizontalAlignment:Text.AlignHCenter;font.bold:true;font.pixelSize:22;color:root.tone;wrapMode:Text.Wrap
            text:({"active":qsTr("TUN active"),"inactive":qsTr("Disconnected"),"connecting":qsTr("Connecting…"),"disconnecting":qsTr("Disconnecting…"),"setup":qsTr("Installing support…"),"failed":qsTr("Attention required"),"missing":qsTr("Setup required"),"unknown":qsTr("Status unknown")})[root.phase]
        }
        Text {
            Layout.fillWidth:true;horizontalAlignment:Text.AlignHCenter;wrapMode:Text.Wrap;color:root.foreground;opacity:0.8
            text:root.phase==="active"?qsTr("System service and TUN interface are active. Internet reachability is not verified."):
                 root.phase==="connecting"?qsTr("Saving settings and requesting administrator approval."):
                 root.phase==="disconnecting"?qsTr("Waiting for the system service to stop."):
                 root.phase==="missing"?qsTr("Install system TUN support once, then connect."):
                 root.phase==="unknown"?qsTr("Refresh to check system support and service status."):
                 root.phase==="failed"?qsTr("Review the error or refresh system status."):
                 qsTr("Choose a connection below to route device traffic.")
        }
        Ui.Button {
            id:primary
            objectName:"devicePrimary"
            Layout.fillWidth:true;Layout.preferredHeight:44
            selected:!root.status.serviceActive&&!root.status.interfaceUp
            bordered:true;focusable:true
            foreground:root.status.serviceActive||root.status.interfaceUp?root.red:root.green
            accent:primary.foreground
            text:root.busy?qsTr("Please wait…"):root.status.serviceActive||root.status.interfaceUp?qsTr("Disconnect"):!root.status.installed?qsTr("Set up TUN support"):qsTr("Connect")
            enabled:!root.busy&&root.status.known===true&&(root.status.serviceActive||root.status.interfaceUp||!root.status.installed||root.canConnect)
            onClicked:{
                if(root.status.serviceActive||root.status.interfaceUp)root.disconnectRequested()
                else if(!root.status.installed)root.setupRequested()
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
            Text {Layout.fillWidth:true;text:qsTr("System engine");color:root.foreground;opacity:0.7}
            Text {text:root.status.installed?"sing-box":qsTr("Not installed");color:root.foreground}
        }
        RowLayout {
            Layout.fillWidth:true
            Text {Layout.fillWidth:true;text:qsTr("TUN interface");color:root.foreground;opacity:0.7}
            Text {text:root.status.known!==true?qsTr("Unknown"):root.status.interfaceUp?"omapp0 · up":qsTr("Inactive");color:root.status.interfaceUp?root.green:root.foreground}
        }
    }
}
