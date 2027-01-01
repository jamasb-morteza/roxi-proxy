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
    readonly property bool isStandby:phase==="standby"
    readonly property color tone: phase==="active"?green:phase==="failed"?red:["connecting","disconnecting","setup"].includes(phase)?blue:["missing","unknown","standby"].includes(phase)?amber:foreground
    Layout.fillWidth:true
    implicitHeight: body.implicitHeight+32
    Component.onCompleted: console.log("RoxiProxy Whole Device circular power v4 loaded")
    radius:14
    color:phase==="active"?Qt.rgba(green.r,green.g,green.b,0.075):phase==="failed"?Qt.rgba(red.r,red.g,red.b,0.075):Qt.rgba(foreground.r,foreground.g,foreground.b,0.045)
    border.width:0
    ColumnLayout {
        id:body
        anchors.fill:parent
        anchors.margins:16
        spacing:12
        RowLayout {
            Layout.fillWidth:true
            Text {font.family: Commons.Style.font.family; text:root.mode==="desktop"?qsTr("BROWSER & APPS"):qsTr("ENTIRE DEVICE");color:root.foreground;font.bold:true;font.pixelSize:Commons.Style.font.bodySmall;opacity:0.65;Layout.fillWidth:true}
            Controls.Button {
                id:refresh
                Layout.preferredWidth:30;Layout.preferredHeight:30
                padding:0;hoverEnabled:true
                enabled:!root.busy
                Accessible.name:qsTr("Refresh status")
                Controls.ToolTip.visible:hovered
                Controls.ToolTip.text:qsTr("Refresh status")
                contentItem:Item {
                    DeviceIcon {anchors.centerIn:parent;width:17;height:17;name:"refresh";ink:root.foreground}
                }
                background:Rectangle {
                    radius:8
                    color:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,refresh.hovered?0.12:0.06)
                    border.width:refresh.activeFocus?1.5:0
                    border.color:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.75)
                }
                onClicked:root.refreshRequested()
            }
        }
        Controls.Button {
            id:primary
            objectName:"devicePrimary"
            Layout.alignment:Qt.AlignHCenter
            Layout.preferredWidth:108
            Layout.preferredHeight:108
            Layout.minimumWidth:108
            Layout.minimumHeight:108
            padding:0
            hoverEnabled:true
            focusPolicy:Qt.StrongFocus
            readonly property bool disconnecting:!!root.status.serviceActive||!!root.status.interfaceUp
            readonly property color ink:root.busy?root.blue:disconnecting?root.red:root.needsSetup||root.isStandby?root.amber:root.green
            text:root.busy?qsTr("Working…"):disconnecting?qsTr("Disconnect"):root.needsSetup?(root.status.updateRequired?qsTr("Update"):qsTr("Set up")):root.isStandby?(root.status.serviceState==="ready_pending_tun"?qsTr("Not enabled"):qsTr("Standby")):qsTr("Connect")
            enabled:!root.busy&&root.status.known===true&&!root.isStandby&&(disconnecting||root.needsSetup||root.status.installed&&root.canConnect)
            Accessible.name:text
            Accessible.description:root.needsSetup?qsTr("Install or update device connection support"):text
            background:Rectangle{
                radius:width/2
                color:Qt.rgba(primary.ink.r,primary.ink.g,primary.ink.b,primary.down?0.27:primary.hovered?0.18:0.09)
                border.width:primary.activeFocus?3:2
                border.color:primary.activeFocus?root.foreground:primary.ink
                opacity:primary.enabled||root.busy?1:0.4
                Behavior on color { ColorAnimation { duration:120 } }
            }
            contentItem:Item {
                Column {
                    anchors.centerIn:parent
                    spacing:5
                    DeviceIcon {
                        anchors.horizontalCenter:parent.horizontalCenter
                        width:34;height:34
                        name:"power";ink:primary.ink
                        visible:!root.busy
                        opacity:primary.enabled?1:0.5
                    }
                    Controls.BusyIndicator {
                        anchors.horizontalCenter:parent.horizontalCenter
                        width:34;height:34
                        running:root.busy
                        visible:running
                    }
                    Text {
                        font.family: Commons.Style.font.family
                        anchors.horizontalCenter:parent.horizontalCenter
                        text:primary.text
                        font.pixelSize:Commons.Style.font.body
                        font.bold:true
                        color:primary.ink
                        opacity:primary.enabled||root.busy?1:0.5
                    }
                }
            }
            onClicked:{
                if(disconnecting)root.disconnectRequested()
                else if(root.needsSetup)root.setupRequested()
                else root.connectRequested()
            }
        }
        Text {
            font.family: Commons.Style.font.family
            Layout.fillWidth:true;horizontalAlignment:Text.AlignHCenter;font.bold:true;font.pixelSize:Commons.Style.font.heading;color:root.tone;wrapMode:Text.Wrap
            text:({"active":root.mode==="desktop"?qsTr("Desktop proxy active"):qsTr("Device routing active"),"inactive":qsTr("Disconnected"),"connecting":qsTr("Connecting…"),"disconnecting":qsTr("Disconnecting…"),"setup":qsTr("Installing support…"),"failed":root.status.killSwitchBlocking?qsTr("Kill switch blocking traffic"):qsTr("Attention required"),"standby":root.status.serviceState==="ready_pending_tun"?qsTr("Helper ready · TUN pending"):qsTr("Helper active · standby"),"missing":qsTr("Setup required"),"unknown":qsTr("Status unknown")})[root.phase]
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true;horizontalAlignment:Text.AlignHCenter;wrapMode:Text.Wrap;color:root.foreground;opacity:0.8
            text:root.phase==="active"?(root.mode==="desktop"?qsTr("Compatible apps use the proxy. Internet not verified."):(root.status.killSwitchArmed?qsTr("System routing active (roxi0 · TCP + DNS). Kill switch armed: traffic is blocked if the tunnel stops. Internet not verified."):qsTr("System routing active (roxi0 · TCP + DNS). Internet not verified."))):
                 root.phase==="connecting"?(root.mode==="desktop"?qsTr("Applying desktop proxy settings."):qsTr("Starting device tunnel…")):
                 root.phase==="disconnecting"?qsTr("Stopping device tunnel and restoring routes."):
                 root.phase==="standby"?(root.status.serviceState==="ready_pending_tun"?qsTr("Network helper handoff is active. Whole-device TUN connect is not enabled in the UI yet — use Browser & apps."):qsTr("Network helper is running and waiting for authenticated daemon handoff. Use Browser & apps for active proxy.")):
                 root.phase==="missing"?(root.mode==="desktop"?qsTr("Desktop proxy settings unavailable."):root.status.updateRequired?qsTr("Update TUN support to fix IPv6 compatibility."):qsTr("Install system connection support once.")):
                 root.phase==="unknown"?qsTr("Refresh to check system support and service status."):
                 root.phase==="failed"?(root.status.killSwitchBlocking?qsTr("The tunnel stopped, so the kill switch is blocking internet traffic. Disconnect to restore direct internet, then connect again."):qsTr("Review the error or refresh system status.")):
                 qsTr("Choose a proxy, then connect.")
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true;visible:!!root.connectHint&&!root.status.serviceActive&&!root.status.interfaceUp&&root.status.installed&&!root.isStandby
            text:root.connectHint;color:root.amber;wrapMode:Text.Wrap;textFormat:Text.PlainText
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true;visible:!!root.error;text:root.error;color:root.red;wrapMode:Text.Wrap;textFormat:Text.PlainText
        }
        Rectangle {
            Layout.fillWidth:true
            Layout.topMargin:4
            radius:10
            color:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.045)
            implicitHeight:metaRows.implicitHeight+20
            ColumnLayout {
                id:metaRows
                anchors.fill:parent
                anchors.margins:10
                spacing:6
                RowLayout {
                    Layout.fillWidth:true
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Connection type");color:root.foreground;opacity:0.68}
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; text:root.mode==="desktop"?qsTr("Desktop proxy"):qsTr("Device tunnel");color:root.foreground;font.bold:true}
                }
                RowLayout {
                    Layout.fillWidth:true
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:root.mode==="desktop"?qsTr("Proxy settings"):qsTr("Helper service");color:root.foreground;opacity:0.68}
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; text:root.status.known!==true?qsTr("Unknown"):root.mode==="desktop"?(root.status.interfaceUp?qsTr("Active"):qsTr("Inactive")):(root.isStandby?(root.status.serviceState==="ready_pending_tun"?qsTr("Ready"):qsTr("Standby")):root.status.interfaceUp?qsTr("Active"):root.status.installed?qsTr("Inactive"):qsTr("Unavailable"));color:root.status.interfaceUp||root.status.serviceState==="ready_pending_tun"?root.green:root.isStandby?root.amber:root.foreground;font.bold:!!root.status.interfaceUp||root.isStandby}
                }
            }
        }
    }
}
