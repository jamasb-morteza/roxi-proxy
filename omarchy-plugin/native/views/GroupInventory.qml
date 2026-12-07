import QtQuick
import QtQuick.Layouts
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id:root
    required property var bridge
    readonly property color foreground:Commons.Color.popups.text
    Text {Layout.fillWidth:true;text:qsTr("Saved Core groups");font.bold:true;color:root.foreground}
    Text {Layout.fillWidth:true;text:qsTr("Organizational groups only. Membership does not activate a connection.");color:root.foreground;wrapMode:Text.Wrap;opacity:0.7}
    Ui.Button {
        Layout.fillWidth:true;text:root.bridge.busy?qsTr("Reading groups…"):qsTr("Refresh groups")
        bordered:true;foreground:root.foreground;enabled:root.bridge.allowed&&!root.bridge.busy
        onClicked:root.bridge.load(null)
    }
    Text {
        Layout.fillWidth:true;visible:root.bridge.checked&&!!root.bridge.error
        text:root.bridge.error==="PROVIDER_SCHEMA_UNSUPPORTED"?qsTr("Group storage is unavailable or uses an older schema. No migration was performed."):
             root.bridge.error==="PROVIDER_STORAGE_ERROR"||root.bridge.error==="PROFILE_NOT_FOUND"?qsTr("Group store unavailable. No store was created."):
             qsTr("Group inventory unavailable: %1").arg(root.bridge.error)
        color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText
    }
    Text {Layout.fillWidth:true;visible:root.bridge.checked&&!root.bridge.error&&!root.bridge.groups.length;text:qsTr("No saved groups on this page.");color:root.foreground}
    Repeater {
        model:root.bridge.groups
        delegate:Rectangle {
            id:tile
            required property var modelData
            Layout.fillWidth:true
            implicitHeight:body.implicitHeight+20
            radius:10
            color:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.055)
            border.color:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.18)
            ColumnLayout {
                id:body
                anchors.fill:parent;anchors.margins:10
                Text {Layout.fillWidth:true;text:tile.modelData.label;color:root.foreground;font.bold:true;textFormat:Text.PlainText;wrapMode:Text.Wrap}
                Text {Layout.fillWidth:true;text:qsTr("%1 saved profiles · Revision %2").arg(tile.modelData.members.length).arg(tile.modelData.revision);color:root.foreground;textFormat:Text.PlainText;wrapMode:Text.Wrap;opacity:0.7}
            }
        }
    }
    Ui.Button {
        Layout.fillWidth:true;visible:root.bridge.nextAfter!==null
        text:qsTr("Next page");bordered:true;foreground:root.foreground;enabled:root.bridge.allowed&&!root.bridge.busy
        onClicked:root.bridge.load(root.bridge.nextAfter)
    }
}
