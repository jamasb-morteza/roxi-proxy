import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui
import "../dto/EngineVersions.js" as Versions
import "../dto/EngineTransfer.js" as Transfer
import "../dto/TransferProgress.js" as Bytes

ColumnLayout {
    id:root
    required property var bridge
    required property string engineId
    property string confirmAction:""
    property string confirmVersion:""
    property bool historyOpen:false
    property double historyId:0
    readonly property var snapshot:bridge.versions?.engine===engineId?bridge.versions:null
    readonly property var records:(snapshot?.history?.records??[]).slice().reverse()
    readonly property var record:records.find(r=>r.id===historyId)??records[0]??null
    readonly property color foreground:Commons.Color.popups.text
    readonly property bool dark:foreground.r+foreground.g+foreground.b>1.5
    onEngineIdChanged:{confirmAction="";confirmVersion="";historyId=0;historyOpen=false}
    Connections {
        target:root.bridge
        function onVersionsChanged(){root.confirmAction="";root.confirmVersion=""}
    }
    function request(action,version){confirmAction=action;confirmVersion=version}
    Ui.Button {
        Layout.fillWidth:true
        text:root.snapshot?qsTr("Refresh managed versions"):qsTr("Manage versions")
        foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065)
        enabled:!root.bridge.busy&&!root.bridge.blocked
        opacity:enabled?1.0:0.45
        onClicked:root.bridge.loadVersions(root.engineId)
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:root.bridge.versionEngine===root.engineId&&!!root.bridge.versionsError
        text:qsTr("Version inventory unavailable: %1").arg(root.bridge.versionsError)
        color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:!!root.snapshot
        text:qsTr("Selected for future use: %1. No process is activated.").arg(root.snapshot?.selected??qsTr("None"))
        color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText
    }
    Repeater {
        model:root.snapshot?.entries??[]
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
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.foreground;font.bold:true;text:tile.modelData.version+(root.snapshot?.selected===tile.modelData.version?" · "+qsTr("Selected"):"");wrapMode:Text.Wrap;textFormat:Text.PlainText}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:tile.modelData.verified?(root.dark?"#8bd5b5":"#16694b"):(root.dark?"#f4a6a6":"#ad3030");text:tile.modelData.verified?qsTr("Signature verified · %1").arg(Bytes.formatBytes(tile.modelData.verified_size)):qsTr("Invalid: %1").arg(tile.modelData.detail);wrapMode:Text.Wrap;textFormat:Text.PlainText}
                RowLayout {
                    Layout.fillWidth:true;spacing:6
                    Ui.Button {Layout.fillWidth:true;visible:tile.modelData.verified&&root.snapshot?.selected!==tile.modelData.version;text:qsTr("Select…");foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.07);enabled:!root.bridge.busy&&!root.bridge.blocked;opacity:enabled?1.0:0.45;onClicked:root.request("select",tile.modelData.version)}
                    Ui.Button {Layout.fillWidth:true;visible:tile.modelData.verified&&root.snapshot?.selected===tile.modelData.version;text:qsTr("Unselect…");foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.07);enabled:!root.bridge.busy&&!root.bridge.blocked;opacity:enabled?1.0:0.45;onClicked:root.request("unselect",tile.modelData.version)}
                    Ui.Button {Layout.fillWidth:true;text:qsTr("Repair…");foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.07);enabled:!root.bridge.busy&&!root.bridge.blocked;opacity:enabled?1.0:0.45;onClicked:root.request("repair",tile.modelData.version)}
                    Ui.Button {Layout.fillWidth:true;visible:tile.modelData.verified&&root.snapshot?.selected!==tile.modelData.version;text:qsTr("Remove…");foreground:root.dark?"#f4a6a6":"#ad3030";bordered:false;background:Qt.rgba(0.95,0.65,0.65,0.12);enabled:!root.bridge.busy&&!root.bridge.blocked;opacity:enabled?1.0:0.45;onClicked:root.request("uninstall",tile.modelData.version)}
                }
            }
        }
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:root.confirmAction!==""
        text:root.confirmAction==="repair"?qsTr("Repair %1 using the matching signed local bundle? Old files are preserved if replaced.").arg(root.confirmVersion):root.confirmAction==="uninstall"?qsTr("Remove verified version %1? Other versions and system packages remain.").arg(root.confirmVersion) :root.confirmAction==="unselect"?qsTr("Clear selected version %1?").arg(root.confirmVersion):qsTr("Select %1 for future use? This does not start or switch an active engine.").arg(root.confirmVersion)
        color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText
    }
    RowLayout {
        Layout.fillWidth:true;visible:root.confirmAction!==""
        Ui.Button {Layout.fillWidth:true;text:qsTr("Cancel");foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);onClicked:root.confirmAction=""}
        Ui.Button {Layout.fillWidth:true;text:qsTr("Confirm");foreground:root.confirmAction==="uninstall"?(root.dark?"#f4a6a6":"#ad3030"):root.foreground;bordered:false;background:root.confirmAction==="uninstall"?Qt.rgba(0.95,0.65,0.65,0.14):Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.10);enabled:!root.bridge.busy&&!root.bridge.blocked;opacity:enabled?1.0:0.45;onClicked:{const action=root.confirmAction;const version=root.confirmVersion;root.confirmAction="";root.bridge.maintain(root.engineId,version,action,true)}}
    }
    Ui.Button {
        Layout.fillWidth:true;visible:root.records.length>0;text:root.historyOpen?qsTr("Hide history"):qsTr("Operation history (%1)").arg(root.records.length)
        foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);onClicked:root.historyOpen=!root.historyOpen
    }
    ColumnLayout {
        Layout.fillWidth:true;visible:root.historyOpen&&!!root.record
        ThemedComboBox {
            Layout.fillWidth:true
            model:root.records.map(r=>"#"+r.id+" · "+r.kind+" "+r.version+" · "+r.outcome)
            currentIndex:root.records.findIndex(r=>r.id===root.record?.id)
            onActivated:root.historyId=root.records[currentIndex].id
        }
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:root.record?new Date(root.record.updated_at_ms).toISOString()+" · "+root.record.outcome:"";color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.record?.transfer;text:Transfer.summary(root.record?.transfer);color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Saved observations, not live service state.");color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText}
        InstallerLogViewer {
            Layout.fillWidth:true
            entries:Versions.entries(root.record)
            foreground:root.foreground;surface:Commons.Color.popups.background
            accent:root.dark?"#8bd5b5":"#16694b";errorColor:root.dark?"#f4a6a6":"#ad3030"
            infoColor:root.dark?"#93c5fd":"#235ba1";warningColor:root.dark?"#f1cc86":"#86551b"
        }
    }
}
