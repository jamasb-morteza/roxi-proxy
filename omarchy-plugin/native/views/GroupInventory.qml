import QtQuick
import QtQuick.Layouts
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id:root
    required property var bridge
    property var profileBridge:null
    readonly property color foreground:Commons.Color.popups.text
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Saved Core groups");font.bold:true;color:root.foreground}
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Organizational groups only. Membership does not activate a connection.");color:root.foreground;wrapMode:Text.Wrap;opacity:0.7}
    Ui.Button {
        Layout.fillWidth:true;text:root.bridge.busy?qsTr("Reading groups…"):qsTr("Refresh groups")
        bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);foreground:root.foreground;enabled:root.bridge.allowed&&!root.bridge.busy
        onClicked:root.bridge.load(null)
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:root.bridge.checked&&!!root.bridge.error
        text:root.bridge.error==="PROVIDER_SCHEMA_UNSUPPORTED"?qsTr("Group storage is unavailable or uses an older schema. No migration was performed."):
             root.bridge.error==="PROVIDER_STORAGE_ERROR"||root.bridge.error==="PROFILE_NOT_FOUND"?qsTr("Group store unavailable. No store was created."):
             qsTr("Group inventory unavailable: %1").arg(root.bridge.error)
        color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText
    }
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:root.bridge.checked&&!root.bridge.error&&!root.bridge.groups.length;text:qsTr("No saved groups on this page.");color:root.foreground}
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:!!root.bridge.notice;color:root.foreground;wrapMode:Text.Wrap
        text:root.bridge.notice==="accepted"?qsTr("Change acknowledged. Review the refreshed group list."):
            root.bridge.notice==="unconfirmed"?qsTr("Change not confirmed. Refresh before retrying."):qsTr("Applying group change…")
    }
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.mutationError;text:root.bridge.mutationError;color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText}
    Ui.Button {
        Layout.fillWidth:true;text:qsTr("Create group…");foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065)
        enabled:root.bridge.allowed&&!root.bridge.busy&&root.bridge.checked&&!root.bridge.error
        onClicked:editor.open("create",null)
    }
    GroupEditor {id:editor;Layout.fillWidth:true;bridge:root.bridge;profileBridge:root.profileBridge}
    Repeater {
        model:root.bridge.groups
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
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:tile.modelData.label;color:root.foreground;font.bold:true;textFormat:Text.PlainText;wrapMode:Text.Wrap}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("%1 saved profiles · Revision %2").arg(tile.modelData.members.length).arg(tile.modelData.revision);color:root.foreground;textFormat:Text.PlainText;wrapMode:Text.Wrap;opacity:0.7}
                Flow {
                    Layout.fillWidth:true;spacing:6
                    Ui.Button {text:qsTr("Rename…");bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);foreground:root.foreground;enabled:!root.bridge.busy;onClicked:editor.open("rename",tile.modelData)}
                    Ui.Button {text:qsTr("Members…");bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);foreground:root.foreground;enabled:!root.bridge.busy&&!!root.profileBridge;onClicked:editor.open("replace-members",tile.modelData)}
                    Ui.Button {text:qsTr("Delete…");bordered:false;background:Qt.rgba(editor.danger.r,editor.danger.g,editor.danger.b,0.10);foreground:editor.danger;enabled:!root.bridge.busy;onClicked:editor.open("delete",tile.modelData)}
                }
            }
        }
    }
    Ui.Button {
        Layout.fillWidth:true;visible:root.bridge.nextAfter!==null
        text:qsTr("Next page");bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);foreground:root.foreground;enabled:root.bridge.allowed&&!root.bridge.busy
        onClicked:root.bridge.load(root.bridge.nextAfter)
    }
}
