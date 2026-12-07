import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id:root
    required property var bridge
    property bool expanded:false
    property bool confirmed:false
    readonly property color ink:Commons.Color.popups.text
    readonly property bool dark:ink.r+ink.g+ink.b>1.5
    readonly property color accent:dark?"#8bd5b5":"#16694b"
    readonly property color danger:dark?"#f4a6a6":"#ad3030"
    Ui.Button {
        Layout.fillWidth:true
        text:root.expanded?qsTr("Hide metadata import"):qsTr("Import profile metadata…")
        foreground:root.ink;bordered:true
        enabled:!root.bridge.busy
        onClicked:root.expanded=!root.expanded
    }
    ColumnLayout {
        Layout.fillWidth:true
        visible:root.expanded
        Text {
            Layout.fillWidth:true;color:root.ink;wrapMode:Text.Wrap
            text:qsTr("Paste a version 1 JSON metadata batch. Up to 128 profiles. No connection links, authentication or provider-specific settings. Import only adds new metadata; it never replaces saved connections.")
        }
        Controls.ScrollView {
            Layout.fillWidth:true;Layout.preferredHeight:140;clip:true
            Controls.TextArea {
                id:input
                placeholderText:qsTr('{"schema_version":1,"profiles":[…]}')
                wrapMode:TextEdit.WrapAnywhere
                readOnly:root.bridge.busy
                onTextChanged:{root.confirmed=false;root.bridge.invalidate()}
            }
        }
        Ui.Button {
            Layout.fillWidth:true
            text:root.bridge.busy?qsTr("Working…"):qsTr("Preview import")
            foreground:root.ink;bordered:true
            enabled:root.bridge.allowed&&!root.bridge.busy&&input.text.length>0&&input.text.length<=65536
            onClicked:{root.confirmed=false;root.bridge.review(input.text)}
        }
        Text {
            Layout.fillWidth:true;visible:!!root.bridge.error;color:root.danger;wrapMode:Text.Wrap;textFormat:Text.PlainText
            text:root.bridge.error==="PROFILE_CONFLICT"?qsTr("Saved profiles changed. Preview again before applying."):qsTr("Import unavailable: %1").arg(root.bridge.error)
        }
        Text {
            Layout.fillWidth:true;visible:!!root.bridge.preview&&!root.bridge.preview.storage_initialized
            text:qsTr("The Core store has not been initialized. No storage was created. Initialize group storage explicitly using the CLI before importing.")
            color:root.ink;wrapMode:Text.Wrap
        }
        Repeater {
            model:root.bridge.preview?.rows??[]
            delegate:RowLayout {
                required property var modelData
                Layout.fillWidth:true
                Text {text:qsTr("Row %1").arg(modelData.index+1);color:root.ink;Layout.fillWidth:true}
                Text {
                    color:modelData.state==="new_metadata"?root.accent:modelData.state==="invalid"?root.danger:root.ink
                    text:({"new_metadata":qsTr("New metadata"),"similar_metadata":qsTr("Similar · skip"),"repeated_metadata":qsTr("Repeated · skip"),"invalid":qsTr("Invalid")})[modelData.state]
                }
            }
        }
        Controls.CheckBox {
            Layout.fillWidth:true;visible:root.bridge.canApply
            text:qsTr("Add new metadata only")
            checked:root.confirmed
            onClicked:root.confirmed=checked
        }
        Ui.Button {
            Layout.fillWidth:true;visible:root.bridge.canApply
            text:qsTr("Apply reviewed import")
            foreground:root.accent;bordered:true;enabled:root.confirmed
            onClicked:{if(root.bridge.apply(input.text,true))root.confirmed=false}
        }
        Text {
            Layout.fillWidth:true;visible:!!root.bridge.receipt;color:root.accent;wrapMode:Text.Wrap
            text:qsTr("Committed: %1 added, %2 similar skipped, %3 repeated skipped. Refresh saved profiles. Runtime connectivity has not been tested.").arg(root.bridge.receipt?.inserted.length??0).arg(root.bridge.receipt?.skipped_similar??0).arg(root.bridge.receipt?.skipped_repeated??0)
        }
        Text {
            Layout.fillWidth:true;visible:root.bridge.notice==="unconfirmed";color:root.danger;wrapMode:Text.Wrap
            text:qsTr("Import outcome unconfirmed. Refresh saved profiles and preview again before retrying.")
        }
    }
}
