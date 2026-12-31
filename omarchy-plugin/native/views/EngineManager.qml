import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui
import "../dto/TransferProgress.js" as TransferProgress
import "../dto/EngineTransfer.js" as EngineTransfer

ColumnLayout {
    id:root
    required property var bridge
    property string selectedId:""
    property bool confirming:false
    property string filter:""
    property string statusFilter:"all"
    property bool showOperation:true
    signal detailsOpened()
    readonly property var selected:bridge.engines.find(e=>e.id===selectedId)
    readonly property var filtered:bridge.engines.filter(e=>{
        const matches=!filter||(e.name+" "+e.protocols.join(" ")).toLowerCase().includes(filter.toLowerCase())
        const managed=e.plan?.state==="installed_verified"||e.plan?.state==="already_installed"
        return matches&&(statusFilter==="all"||statusFilter==="managed"&&managed
            ||statusFilter==="system"&&e.candidate_count>0
            ||statusFilter==="available"&&["available_verified","available_online"].includes(e.plan?.state))
    })
    readonly property int columns:width>=720?3:width>=360?2:1
    function stageLabel(stage) {
        switch(stage){case "downloading":return qsTr("Download signed release");case "applying_maintenance":return qsTr("Apply verified maintenance");case "verifying":return qsTr("Verify signed bundle");case "installing":return qsTr("Publish verified files");case "installed":return qsTr("Files installed");default:return qsTr("Check installed version")}
    }
    Connections {
        target:root.bridge
        function onEnginesChanged(){root.confirming=false}
        function onOutcomeChanged(){if(root.bridge.outcome==="running")root.showOperation=true}
    }
    RowLayout {
        Layout.fillWidth:true
        Text {font.family: Commons.Style.font.family; Layout.fillWidth:true;text:qsTr("Engine Manager");color:Commons.Color.popups.text;font.bold:true;font.pixelSize:Commons.Style.font.heading;textFormat:Text.PlainText}
        Ui.Button {text:qsTr("Refresh");foreground:Commons.Color.popups.text;bordered:false;background:Qt.rgba(Commons.Color.popups.text.r,Commons.Color.popups.text.g,Commons.Color.popups.text.b,0.065);enabled:!root.bridge.busy&&!root.bridge.blocked;opacity:enabled?1.0:0.45;onClicked:root.bridge.refresh()}
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true
        text:qsTr("Optional engines · no automatic downloads. File discovery is not connection readiness.")
        color:Commons.Color.popups.text;opacity:0.75;wrapMode:Text.Wrap;textFormat:Text.PlainText
    }
    Controls.TextField {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true
        placeholderText:qsTr("Find an engine or protocol")
        text:root.filter;onTextEdited:root.filter=text
        color:Commons.Color.popups.text
        placeholderTextColor:Qt.rgba(color.r,color.g,color.b,0.65)
        background:Rectangle {radius:8;color:Qt.rgba(Commons.Color.popups.text.r,Commons.Color.popups.text.g,Commons.Color.popups.text.b,parent.activeFocus?0.09:0.055);border.width:parent.activeFocus?1.5:0;border.color:Commons.Color.accent}
    }
    ThemedComboBox {
        Layout.fillWidth:true
        model:[qsTr("All engines"),qsTr("Managed versions"),qsTr("System candidates"),qsTr("Available releases")]
        currentIndex:["all","managed","system","available"].indexOf(root.statusFilter)
        onActivated:root.statusFilter=["all","managed","system","available"][currentIndex]
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:!!root.bridge.catalogError||root.bridge.engines.length===0
        text:root.bridge.catalogError?qsTr("Catalog unavailable: %1").arg(root.bridge.catalogError):root.bridge.busy?qsTr("Inspecting engines…"):qsTr("Refresh to inspect engine candidates.")
        color:Commons.Color.popups.text;wrapMode:Text.Wrap;textFormat:Text.PlainText
    }
    ColumnLayout {
        Layout.fillWidth:true;visible:!!root.selected
        RowLayout {
            Layout.fillWidth:true
            Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:root.selected?.name??"";color:Commons.Color.popups.text;font.bold:true;textFormat:Text.PlainText;wrapMode:Text.Wrap}
            Ui.Button {text:qsTr("Close details");foreground:Commons.Color.popups.text;bordered:false;background:Qt.rgba(Commons.Color.popups.text.r,Commons.Color.popups.text.g,Commons.Color.popups.text.b,0.065);onClicked:{root.selectedId="";root.confirming=false}}
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true
            text:qsTr("Detected candidates: %1 · Package: %2").arg(root.selected?.candidate_count??0).arg(root.selected?.package??qsTr("Unknown"))
            color:Commons.Color.popups.text;textFormat:Text.PlainText;wrapMode:Text.Wrap
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true
            text:root.selected?.plan?.state==="available_online"?qsTr("Pinned online release %1 · Size verified before download").arg(root.selected.plan.version):root.selected?.plan?qsTr("Signed local release %1 · %2").arg(root.selected.plan.version).arg(TransferProgress.formatBytes(root.selected.plan.verified_size??0)):
                qsTr("Managed release unavailable (%1)").arg(root.selected?.detail??"UNKNOWN")
            color:Commons.Color.popups.text;textFormat:Text.PlainText;wrapMode:Text.Wrap
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true
            text:qsTr("Installing files does not activate the engine. Existing system packages remain unchanged.")
            color:Commons.Color.popups.text;opacity:0.8;textFormat:Text.PlainText;wrapMode:Text.Wrap
        }
        Ui.Button {
            Layout.fillWidth:true
            visible:["available_verified","available_online"].includes(root.selected?.plan?.state)&&!root.confirming
            text:root.selected?.plan?.state==="available_online"?qsTr("Download & install…"):qsTr("Install signed release…")
            foreground:Commons.Color.popups.text;bordered:false;background:Qt.rgba(Commons.Color.popups.text.r,Commons.Color.popups.text.g,Commons.Color.popups.text.b,0.065)
            enabled:!root.bridge.busy&&!root.bridge.blocked
            opacity:enabled?1.0:0.45
            onClicked:root.confirming=true
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true;visible:root.confirming
            text:qsTr("Confirm installation of %1 %2 into RoxiProxy's private version store?").arg(root.selected?.name??"").arg(root.selected?.plan?.version??"")
            color:Commons.Color.popups.text;textFormat:Text.PlainText;wrapMode:Text.Wrap
        }
        RowLayout {
            Layout.fillWidth:true;visible:root.confirming
            Ui.Button {Layout.fillWidth:true;text:qsTr("Cancel");foreground:Commons.Color.popups.text;bordered:false;background:Qt.rgba(Commons.Color.popups.text.r,Commons.Color.popups.text.g,Commons.Color.popups.text.b,0.065);onClicked:root.confirming=false}
            Ui.Button {Layout.fillWidth:true;text:qsTr("Confirm");foreground:Commons.Color.popups.text;bordered:false;background:Qt.rgba(Commons.Color.accent.r,Commons.Color.accent.g,Commons.Color.accent.b,0.16);enabled:!root.bridge.busy&&!root.bridge.blocked;opacity:enabled?1.0:0.45;onClicked:{root.confirming=false;root.bridge.install(root.selectedId,true)}}
        }
        EngineVersions {
            Layout.fillWidth:true
            bridge:root.bridge
            engineId:root.selectedId
            visible:["sing-box","xray"].includes(root.selectedId)
        }
    }
    Ui.Button {
        Layout.fillWidth:true
        visible:root.bridge.outcome!==""&&!["running","verifying_status"].includes(root.bridge.outcome)
        text:root.showOperation?qsTr("Hide last installation"):qsTr("View last installation")
        foreground:Commons.Color.popups.text;bordered:false;background:Qt.rgba(Commons.Color.popups.text.r,Commons.Color.popups.text.g,Commons.Color.popups.text.b,0.065)
        onClicked:root.showOperation=!root.showOperation
    }
    InstallerProgressCard {
        id:progressCard
        Layout.fillWidth:true
        visible:root.bridge.outcome!==""&&(root.showOperation||operationActive)
        heading:qsTr("Engine · %1").arg(root.bridge.targetId)
        subtitle:qsTr("%1 · %2").arg(root.bridge.operation).arg(root.bridge.targetVersion)
        outcome:root.bridge.outcome
        operationActive:["running","verifying_status"].includes(outcome)
        elapsedSeconds:root.bridge.elapsed
        entries:root.bridge.logs
        readonly property var sample:root.bridge.online&&root.bridge.phases.slice(-1)[0]==="downloading"?root.bridge.transfer:null
        transferFraction:sample&&sample.total!==null?sample.received/sample.total:-1
        transferLabel:sample?sample.file:""
        transferSummary:EngineTransfer.summary(sample)
        stages:{
            const plan=root.bridge.operation!=="install"?["applying_maintenance"]:root.bridge.online?["downloading","verifying","installing"]:["verifying","installing"]
            const observed=root.bridge.phases
            const last=observed.slice(-1)[0]
            const result=plan.map(stage=>({label:root.stageLabel(stage),status:
                observed.indexOf(stage)>=0&&(last!==stage||outcome==="confirmed"||outcome==="verifying_status")?"done":
                outcome==="failed"&&last===stage?"failed":outcome==="running"&&(last===stage||!last&&plan[0]===stage)?"running":operationActive?"pending":"unreported"}))
            result.push({label:qsTr("Recheck stored version"),status:outcome==="confirmed"?"done":outcome==="verifying_status"?"running":outcome==="unverified"?"failed":operationActive?"pending":"unreported"})
            return result
        }
        summary:outcome==="confirmed"?qsTr("Stored version state verified. No engine was started."):outcome==="failed"?qsTr("Installation failed (%1). Review refreshed catalog.").arg(root.bridge.operationError):outcome==="unverified"?qsTr("Installed version could not be independently confirmed."):qsTr("Do not exit or reload the shell during installation.")
    }
    GridLayout {
        Layout.fillWidth:true
        columns:root.columns
        columnSpacing:8;rowSpacing:8
        Repeater {
            model:root.filtered
            delegate:EngineTile {
                required property var modelData
                entry:modelData
                Layout.fillWidth:true
                Layout.preferredWidth:Math.max(1,(root.width-(root.columns-1)*8)/root.columns)
                Layout.minimumWidth:0
                Layout.fillHeight:true
                motionEnabled:progressCard.motionEnabled
                selected:root.selectedId===entry.id
                operationActive:root.bridge.targetId===entry.id&&["running","verifying_status"].includes(root.bridge.outcome)
                operationStage:root.stageLabel(root.bridge.phases.slice(-1)[0])
                onActivated:{root.selectedId=entry.id;root.confirming=false;root.detailsOpened()}
            }
        }
    }
}
