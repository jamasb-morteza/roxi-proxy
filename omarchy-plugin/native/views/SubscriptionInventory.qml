import QtQuick
import QtQuick.Layouts
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id:root
    required property var bridge
    property bool expanded:false
    readonly property color ink:Commons.Color.popups.text
    readonly property bool dark:ink.r+ink.g+ink.b>1.5
    readonly property color accent:dark?"#8bd5b5":"#16694b"
    readonly property color danger:dark?"#f4a6a6":"#ad3030"
    function stamp(ms){return ms===null||ms===undefined?qsTr("Not recorded"):Qt.formatDateTime(new Date(ms),"yyyy-MM-dd hh:mm:ss")}
    Ui.Button {
        Layout.fillWidth:true;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065)
        text:root.expanded?qsTr("Hide subscriptions"):qsTr("Saved subscriptions & history")
        onClicked:root.expanded=!root.expanded
    }
    ColumnLayout {
        Layout.fillWidth:true;visible:root.expanded
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Local metadata sources only. Refresh history does not verify connectivity.");color:root.ink;wrapMode:Text.Wrap}
        Ui.Button {Layout.fillWidth:true;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:qsTr("Refresh subscriptions");enabled:root.bridge.allowed&&!root.bridge.busy;onClicked:root.bridge.load(null)}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.error;color:root.danger;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:qsTr("Inventory unavailable: %1").arg(root.bridge.error)}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:root.bridge.checked&&!root.bridge.error&&!root.bridge.subscriptions.length;color:root.ink;text:qsTr("No saved subscriptions on this page.")}
        Repeater {
            model:root.bridge.subscriptions
            delegate:Rectangle {
                id:tile
                required property var modelData
                Layout.fillWidth:true;implicitHeight:body.implicitHeight+24;radius:10
                color:root.bridge.selected===modelData.id?Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.12):Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.05)
                ColumnLayout {
                    id:body
                    anchors.fill:parent;anchors.margins:12;spacing:6
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:tile.modelData.label;font.bold:true;color:root.ink;wrapMode:Text.Wrap;textFormat:Text.PlainText}
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("%1 references · Revision %2").arg(tile.modelData.references.length).arg(tile.modelData.revision);color:root.ink}
                    Ui.Button {Layout.fillWidth:true;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:qsTr("Read refresh history");enabled:root.bridge.allowed&&!root.bridge.busy;onClicked:root.bridge.loadHistory(tile.modelData.id,null)}
                }
            }
        }
        Ui.Button {Layout.fillWidth:true;visible:root.bridge.nextAfter!==null;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:qsTr("Next source page");enabled:root.bridge.allowed&&!root.bridge.busy;onClicked:root.bridge.load(root.bridge.nextAfter)}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.historyError;color:root.danger;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:root.bridge.historyError==="PROVIDER_SCHEMA_UNSUPPORTED"?qsTr("History requires explicit schema v4 initialization. No migration was performed."):qsTr("History unavailable: %1").arg(root.bridge.historyError)}
        ColumnLayout {
            Layout.fillWidth:true;visible:!!root.bridge.history
            Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.accent;text:qsTr("Last success: %1").arg(root.stamp(root.bridge.history?.last_success_at_ms));wrapMode:Text.Wrap}
            Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.danger;text:qsTr("Last failure: %1").arg(root.stamp(root.bridge.history?.last_failure_at_ms));wrapMode:Text.Wrap}
            Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;visible:!root.bridge.history?.attempts.length;text:qsTr("No recorded attempts.")}
            Repeater {
                model:root.bridge.history?.attempts??[]
                delegate:ColumnLayout {
                    required property var modelData
                    Layout.fillWidth:true
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:modelData.error_code?root.danger:root.accent;text:qsTr("%1 · %2 ms").arg(root.stamp(modelData.completed_at_ms)).arg(modelData.duration_ms);wrapMode:Text.Wrap}
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:modelData.error_code??qsTr("%1 added · %2 updated · %3 unchanged · %4 detached").arg(modelData.added).arg(modelData.updated).arg(modelData.unchanged).arg(modelData.detached)}
                }
            }
            Ui.Button {Layout.fillWidth:true;visible:root.bridge.history?.next_before!=null;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:qsTr("Older attempts");enabled:root.bridge.allowed&&!root.bridge.busy;onClicked:root.bridge.loadHistory(root.bridge.selected,root.bridge.history.next_before)}
        }
    }
}
