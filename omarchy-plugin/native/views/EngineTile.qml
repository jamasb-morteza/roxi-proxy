import QtQuick
import QtQuick.Layouts
import qs.Commons as Commons
import qs.Ui as Ui

Rectangle {
    id:root
    required property var entry
    property bool selected:false
    property bool operationActive:false
    property bool motionEnabled:true
    property string operationStage:""
    signal activated()
    readonly property color foreground:Commons.Color.popups.text
    readonly property bool dark:foreground.r+foreground.g+foreground.b>1.5
    readonly property color accent:dark?"#8bd5b5":"#16694b"
    readonly property color info:dark?"#93c5fd":"#235ba1"
    readonly property bool managed:entry.plan?.state==="installed_verified"||entry.plan?.state==="already_installed"
    readonly property bool external:entry.candidate_count>0
    implicitWidth:180
    implicitHeight:body.implicitHeight+24
    radius:10
    color:selected?Qt.rgba(accent.r,accent.g,accent.b,0.12):Qt.rgba(foreground.r,foreground.g,foreground.b,0.05)
    ColumnLayout {
        id:body
        anchors.fill:parent
        anchors.margins:12
        spacing:7
        RowLayout {
            Layout.fillWidth:true
            Rectangle {
                Layout.preferredWidth:32;Layout.preferredHeight:32;radius:8
                color:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.16)
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; anchors.centerIn:parent;color:root.accent;font.bold:true;text:root.entry.id==="sing-box"?"S":root.entry.id==="xray"?"X":root.entry.id==="openssh"?"SSH":root.entry.id==="wireguard"?"W":root.entry.name.slice(0,1)}
            }
            Item {Layout.fillWidth:true}
            Text {font.family: Commons.Style.font.family; color:root.foreground;opacity:0.65;font.pixelSize:Commons.Style.font.caption;text:root.entry.priority==="baseline"?qsTr("Baseline"):qsTr("Later")}
        }
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:root.entry.name;color:root.foreground;font.bold:true;textFormat:Text.PlainText;wrapMode:Text.Wrap}
        Text {
            font.family: Commons.Style.font.family
            Layout.fillWidth:true
            text:root.managed?qsTr("Managed files verified"):root.external?qsTr("System candidate"):root.entry.delivery==="native"?qsTr("Native · planned"):["available_verified","available_online"].includes(root.entry.plan?.state)?qsTr("Signed release available"):qsTr("Not detected")
            color:root.managed?root.accent:root.external?root.info:root.foreground
            font.pixelSize:Commons.Style.font.bodySmall;wrapMode:Text.Wrap;textFormat:Text.PlainText
        }
        Text {
            font.family: Commons.Style.font.family
            Layout.fillWidth:true
            text:root.managed?root.entry.plan.version:root.entry.package_version?qsTr("Package %1").arg(root.entry.package_version):root.entry.plan?.version?qsTr("Release %1").arg(root.entry.plan.version):qsTr("Version unknown")
            color:root.foreground;opacity:0.8;font.pixelSize:Commons.Style.font.bodySmall;textFormat:Text.PlainText;wrapMode:Text.Wrap
        }
        Text {
            font.family: Commons.Style.font.family
            Layout.fillWidth:true
            text:root.entry.protocols.map(p=>p.toUpperCase()).join(" · ")
            color:root.foreground;opacity:0.7;font.pixelSize:Commons.Style.font.bodySmall;wrapMode:Text.Wrap;textFormat:Text.PlainText
        }
        Rectangle {
            Layout.fillWidth:true
            Layout.preferredHeight:6
            visible:root.operationActive
            radius:3;clip:true;color:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.15)
            Rectangle {
                id:highlight
                width:parent.width*0.3;height:parent.height;radius:3;color:root.accent
                Connections { target:root; function onMotionEnabledChanged(){if(!root.motionEnabled) highlight.x=0} }
                NumberAnimation on x {running:root.operationActive&&root.visible&&root.motionEnabled;from:-highlight.width;to:highlight.parent.width;duration:1100;loops:Animation.Infinite}
            }
        }
        Text {font.family: Commons.Style.font.family; Layout.fillWidth:true;visible:root.operationActive;text:root.operationStage;color:root.info;font.pixelSize:Commons.Style.font.bodySmall;wrapMode:Text.Wrap;textFormat:Text.PlainText}
        Item {Layout.fillHeight:true}
        Ui.Button {
            Layout.fillWidth:true
            text:["available_verified","available_online"].includes(root.entry.plan?.state)?qsTr("Install…"):qsTr("Details")
            bordered:false;focusable:true;foreground:root.foreground
            background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.07)
            onClicked:root.activated()
        }
    }
}
