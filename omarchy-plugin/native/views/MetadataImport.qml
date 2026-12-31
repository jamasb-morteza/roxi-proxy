import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id:root
    required property var bridge
    property bool expanded:false
    readonly property bool reimport:bridge.mode==="reimport"
    property bool confirmed:false
    readonly property color ink:Commons.Color.popups.text
    readonly property bool dark:ink.r+ink.g+ink.b>1.5
    readonly property color accent:dark?"#8bd5b5":"#16694b"
    readonly property color danger:dark?"#f4a6a6":"#ad3030"
    Ui.Button {
        Layout.fillWidth:true
        text:root.reimport?(root.expanded?qsTr("Hide metadata updates"):qsTr("Update saved profile metadata…")):(root.expanded?qsTr("Hide metadata import"):qsTr("Import profile metadata…"))
        foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065)
        enabled:!root.bridge.busy
        onClicked:root.expanded=!root.expanded
    }
    ColumnLayout {
        Layout.fillWidth:true
        visible:root.expanded
        spacing:6
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true;color:root.ink;wrapMode:Text.Wrap
            text:root.reimport?qsTr("Paste version 1 updates containing an exact profile ID, expected_revision and spec. Existing group memberships are preserved. No authentication data is accepted."):qsTr("Paste a version 1 JSON metadata batch. Up to 128 profiles. No connection links, authentication or provider-specific settings. Import only adds new metadata; it never replaces saved connections.")
        }
        Controls.ScrollView {
            Layout.fillWidth:true;Layout.preferredHeight:140;clip:true
            Controls.TextArea {
                id:input
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                color:root.ink
                placeholderTextColor:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.5)
                selectionColor:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.35)
                padding:Commons.Style.space(10)
                background:Rectangle {radius:Commons.Style.space(8);color:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,parent.activeFocus?0.08:0.05);border.width:parent.activeFocus?1.5:0;border.color:root.accent}
                placeholderText:root.reimport?qsTr('{"schema_version":1,"updates":[…]}'):qsTr('{"schema_version":1,"profiles":[…]}')
                wrapMode:TextEdit.WrapAnywhere
                readOnly:root.bridge.busy
                onTextChanged:{root.confirmed=false;root.bridge.invalidate()}
            }
        }
        Ui.Button {
            Layout.fillWidth:true
            text:root.bridge.busy?qsTr("Working…"):root.reimport?qsTr("Preview updates"):qsTr("Preview import")
            foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065)
            enabled:root.bridge.allowed&&!root.bridge.busy&&input.text.length>0&&input.text.length<=65536
            onClicked:{root.confirmed=false;root.bridge.review(input.text)}
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true;visible:!!root.bridge.error;color:root.danger;wrapMode:Text.Wrap;textFormat:Text.PlainText
            text:root.bridge.error==="PROFILE_CONFLICT"?qsTr("Saved profiles changed. Preview again before applying."):qsTr("Import unavailable: %1").arg(root.bridge.error)
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true;visible:!root.reimport&&!!root.bridge.preview&&!root.bridge.preview.storage_initialized
            text:qsTr("The Core store has not been initialized. No storage was created. Initialize group storage explicitly using the CLI before importing.")
            color:root.ink;wrapMode:Text.Wrap
        }
        Repeater {
            model:root.bridge.preview?.rows??[]
            delegate:RowLayout {
                required property var modelData
                Layout.fillWidth:true
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; text:root.reimport?qsTr("Row %1 · %2").arg(modelData.index+1).arg(modelData.id.slice(0,8)):qsTr("Row %1").arg(modelData.index+1);color:root.ink;Layout.fillWidth:true}
                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    color:root.reimport?(modelData.changed?root.accent:root.ink):modelData.state==="new_metadata"?root.accent:modelData.state==="invalid"?root.danger:root.ink
                    text:root.reimport?(modelData.endpoint_changed?qsTr("Endpoint change"):modelData.changed?qsTr("Metadata change"):qsTr("Unchanged")):({"new_metadata":qsTr("New metadata"),"similar_metadata":qsTr("Similar · skip"),"repeated_metadata":qsTr("Repeated · skip"),"invalid":qsTr("Invalid")})[modelData.state]
                }
            }
        }
        ThemedCheckBox {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true;visible:root.bridge.canApply
            text:root.reimport?qsTr("Update only the reviewed saved profiles"):qsTr("Add new metadata only")
            checked:root.confirmed
            onClicked:root.confirmed=checked
        }
        Ui.Button {
            Layout.fillWidth:true;visible:root.bridge.canApply
            text:root.reimport?qsTr("Apply reviewed updates"):qsTr("Apply reviewed import")
            foreground:root.accent;bordered:false;background:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.14);enabled:root.confirmed
            onClicked:{if(root.bridge.apply(input.text,true))root.confirmed=false}
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true;visible:!!root.bridge.receipt;color:root.accent;wrapMode:Text.Wrap
            text:root.reimport?qsTr("Committed: %1 updated, %2 unchanged. Refresh saved profiles. Runtime connectivity has not been tested.").arg(root.bridge.receipt?.updated.length??0).arg(root.bridge.receipt?.unchanged??0):qsTr("Committed: %1 added, %2 similar skipped, %3 repeated skipped. Refresh saved profiles. Runtime connectivity has not been tested.").arg(root.bridge.receipt?.inserted.length??0).arg(root.bridge.receipt?.skipped_similar??0).arg(root.bridge.receipt?.skipped_repeated??0)
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true;visible:root.bridge.notice==="unconfirmed";color:root.danger;wrapMode:Text.Wrap
            text:qsTr("Import outcome unconfirmed. Refresh saved profiles and preview again before retrying.")
        }
    }
}
