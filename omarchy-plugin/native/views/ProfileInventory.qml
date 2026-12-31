import QtQuick
import QtQuick.Layouts
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id:root
    required property var bridge
    readonly property color foreground:Commons.Color.popups.text
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Saved Core profiles");font.bold:true;color:root.foreground}
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Read-only inventory. Saved profiles are not active connections or verified routes.");color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText;opacity:0.7}
    Ui.Button {
        Layout.fillWidth:true;text:root.bridge.busy?qsTr("Reading profiles…"):qsTr("Refresh profiles")
        bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);foreground:root.foreground;enabled:root.bridge.allowed&&!root.bridge.busy
        onClicked:root.bridge.load(null)
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:root.bridge.checked&&!!root.bridge.error
        text:root.bridge.error==="PROFILE_STORE_UNAVAILABLE"?qsTr("Profile store is not available. No store was created."):qsTr("Inventory unavailable: %1").arg(root.bridge.error)
        color:root.foreground;textFormat:Text.PlainText;wrapMode:Text.Wrap
    }
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:root.bridge.checked&&!root.bridge.error&&!root.bridge.profiles.length;text:qsTr("No saved profiles on this page.");color:root.foreground}
    Repeater {
        model:root.bridge.profiles
        delegate:Rectangle {
            id:tile
            required property var modelData
            Layout.fillWidth:true
            implicitHeight:body.implicitHeight+24
            radius:10
            color:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.05)
            ColumnLayout {
                id:body
                anchors.fill:parent;anchors.margins:12;spacing:5
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:tile.modelData.label;color:root.foreground;font.bold:true;textFormat:Text.PlainText;wrapMode:Text.Wrap}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:tile.modelData.engine+" · "+tile.modelData.protocol+" · "+tile.modelData.transport+" · "+tile.modelData.security;color:root.foreground;textFormat:Text.PlainText;wrapMode:Text.Wrap}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Revision %1 · %2").arg(tile.modelData.revision).arg(tile.modelData.has_credential?qsTr("Credential stored"):qsTr("No credential"));color:root.foreground;textFormat:Text.PlainText;wrapMode:Text.Wrap;opacity:0.7}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Route not verified");color:root.foreground;opacity:0.65}
            }
        }
    }
    Ui.Button {
        Layout.fillWidth:true;visible:root.bridge.nextAfter!==null
        text:qsTr("Next page");bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);foreground:root.foreground;enabled:root.bridge.allowed&&!root.bridge.busy
        onClicked:root.bridge.load(root.bridge.nextAfter)
    }
}
