import QtQuick
import QtQuick.Layouts
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id:root
    required property var bridge
    property var confirmIdentity:null
    readonly property color foreground:Commons.Color.popups.text
    readonly property bool dark:foreground.r+foreground.g+foreground.b>1.5
    readonly property color danger:dark?"#f4a6a6":"#ad3030"
    Connections {target:root.bridge;function onConnectionsChanged(){root.confirmIdentity=null}}
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Core connection sessions");font.bold:true;color:root.foreground}
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Process lifecycle only. Listener observation does not verify a route.");color:root.foreground;wrapMode:Text.Wrap;opacity:0.7}
    Ui.Button {
        Layout.fillWidth:true;text:root.bridge.busy?qsTr("Checking sessions…"):qsTr("Refresh sessions")
        bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);foreground:root.foreground;enabled:root.bridge.allowed&&!root.bridge.busy
        onClicked:root.bridge.refresh()
    }
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:root.bridge.checked&&!!root.bridge.error;text:qsTr("Session inventory unavailable: %1").arg(root.bridge.error);color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText}
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:root.bridge.checked&&!root.bridge.error&&!root.bridge.connections.length;text:qsTr("No profile-bound sessions listed.");color:root.foreground;wrapMode:Text.Wrap}
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:!!root.bridge.stopState
        text:root.bridge.stopState==="no_longer_listed"?qsTr("Previous session is no longer listed."):
            root.bridge.stopState==="awaiting_exit"?qsTr("Stop accepted. Refresh to confirm removal."):
            root.bridge.stopState==="unconfirmed"?qsTr("Stop outcome unconfirmed. Refresh and review."):
            qsTr("Checking stop request…")
        color:root.foreground;wrapMode:Text.Wrap
    }
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.stopError;text:root.bridge.stopError;color:root.danger;wrapMode:Text.Wrap;textFormat:Text.PlainText}
    Repeater {
        model:root.bridge.connections
        delegate:Rectangle {
            id:tile
            required property var modelData
            Layout.fillWidth:true
            implicitHeight:body.implicitHeight+24
            radius:10
            color:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.05)
            ColumnLayout {
                id:body
                anchors.fill:parent;anchors.margins:12;spacing:6
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:tile.modelData.engine+" · "+tile.modelData.protocol+" · "+tile.modelData.version;font.bold:true;color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Profile %1 · revision %2").arg(tile.modelData.identity.profile_id).arg(tile.modelData.identity.revision);color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:tile.modelData.listener_observed?qsTr("Listener observed"):tile.modelData.phase.replaceAll("_"," ");color:root.foreground;textFormat:Text.PlainText}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Route not verified · restarts %1").arg(tile.modelData.restarts);color:root.foreground;opacity:0.7;wrapMode:Text.Wrap}
                Ui.Button {Layout.fillWidth:true;visible:tile.modelData.phase!=="stopping";text:qsTr("Stop session…");bordered:false;background:Qt.rgba(root.danger.r,root.danger.g,root.danger.b,0.10);foreground:root.danger;enabled:root.bridge.allowed&&!root.bridge.busy;onClicked:root.confirmIdentity=tile.modelData.identity}
            }
        }
    }
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:root.confirmIdentity!==null;text:qsTr("Stop only this observed session incarnation?");color:root.foreground;wrapMode:Text.Wrap}
    RowLayout {
        Layout.fillWidth:true;visible:root.confirmIdentity!==null
        Ui.Button {Layout.fillWidth:true;text:qsTr("Cancel");foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);onClicked:root.confirmIdentity=null}
        Ui.Button {Layout.fillWidth:true;text:qsTr("Confirm stop");foreground:root.danger;bordered:false;background:Qt.rgba(root.danger.r,root.danger.g,root.danger.b,0.12);enabled:root.bridge.allowed&&!root.bridge.busy;onClicked:{const target=root.confirmIdentity;root.confirmIdentity=null;root.bridge.stop(target,true)}}
    }
}
