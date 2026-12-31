import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui
import "../dto/Connections.js" as Identity
import "../dto/Monitoring.js" as DTO

ColumnLayout {
    id:root
    required property var bridge
    required property var groupBridge
    property bool expanded:false
    property var confirmation:null
    readonly property color ink:Commons.Color.popups.text
    readonly property bool dark:ink.r+ink.g+ink.b>1.5
    readonly property color accent:dark?"#8bd5b5":"#16694b"
    readonly property color danger:dark?"#f4a6a6":"#ad3030"
    readonly property color warning:dark?"#f1cc86":"#86551b"
    function policy(id){return bridge.report?.policies.find(p=>Identity.same(p.identity,id))??null}
    function metric(value){return value===null||value===undefined?"—":Number(value).toFixed(1)}
    function phase(value){return value===null?qsTr("Absent"):({unchecked:qsTr("Unchecked"),checking:qsTr("Checking"),passed:qsTr("Passed"),failed:qsTr("Failed"),expired:qsTr("Expired")})[value]??qsTr("Unknown")}
    Connections {target:root.bridge;function onReportChanged(){root.confirmation=null}}
    Connections {target:root.groupBridge;function onGroupsChanged(){root.confirmation=null}}
    Ui.Button {Layout.fillWidth:true;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:root.expanded?qsTr("Hide connection monitoring"):qsTr("Connection monitoring");onClicked:root.expanded=!root.expanded}
    ColumnLayout {
        Layout.fillWidth:true;visible:root.expanded;spacing:8
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;wrapMode:Text.Wrap;text:qsTr("Native diagnostic sessions only. Monitoring is off by default, ends with the session or Core restart, and never authorizes app routing. Observations below are from the last read.")}
        Ui.Button {Layout.fillWidth:true;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:root.bridge.busy?qsTr("Working…"):qsTr("Refresh monitoring status");enabled:root.bridge.allowed&&!root.bridge.busy;onClicked:root.bridge.refresh()}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.error;color:root.danger;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:root.bridge.error}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.notice;color:root.ink;wrapMode:Text.Wrap;text:root.bridge.notice==="accepted"?qsTr("Request accepted. Refresh to confirm current state."):qsTr("Request outcome unconfirmed. Refresh before retrying.")}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.report&&!root.bridge.report.sessions.length;color:root.ink;text:qsTr("No prepared Native diagnostic sessions.")}
        Repeater {
            model:root.bridge.report?.sessions??[]
            delegate:Rectangle {
                id:tile
                required property var modelData
                readonly property var policy:root.policy(modelData.identity)
                Layout.fillWidth:true;implicitHeight:body.implicitHeight+24;radius:10
                color:tile.policy?Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.10):Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.05)
                ColumnLayout {
                    id:body
                    anchors.fill:parent;anchors.margins:12;spacing:6
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;font.bold:true;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:tile.modelData.protocol.toUpperCase()+" · "+(tile.modelData.target?tile.modelData.target.host+":"+tile.modelData.target.port:qsTr("Listener absent"))}
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;textFormat:Text.PlainText;wrapMode:Text.Wrap;text:qsTr("Profile %1 · Revision %2").arg(tile.modelData.identity.profile_id).arg(tile.modelData.identity.revision)}
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:tile.modelData.health==="passed"?root.accent:tile.modelData.health==="failed"?root.danger:root.warning;text:root.phase(tile.modelData.health)+(tile.modelData.latency_ms===null?"":" · "+tile.modelData.latency_ms+" ms");wrapMode:Text.Wrap}
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;textFormat:Text.PlainText;wrapMode:Text.Wrap;text:tile.policy?qsTr("Every %1 s · due in %2 s when read").arg(tile.policy.interval_seconds).arg(Math.ceil(tile.policy.next_due_ms/1000)):qsTr("Automatic monitoring off")}
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.danger;visible:!!tile.policy?.last_admission_error;textFormat:Text.PlainText;text:tile.policy?.last_admission_error??"";wrapMode:Text.Wrap}
                    Ui.Button {Layout.fillWidth:true;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:qsTr("Read quality metrics");enabled:root.bridge.allowed&&!root.bridge.busy&&tile.modelData.listener_observed;onClicked:root.bridge.readHistory(tile.modelData)}
                    RowLayout {
                        Layout.fillWidth:true
                        ThemedComboBox {id:interval;model:[30,60,120,300,900,3600];currentIndex:1;enabled:!tile.policy&&!root.bridge.busy}
                        Ui.Button {Layout.fillWidth:true;foreground:tile.policy?root.danger:root.accent;bordered:false;background:tile.policy?Qt.rgba(root.danger.r,root.danger.g,root.danger.b,0.10):Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.12);text:tile.policy?qsTr("Disable…"):qsTr("Enable…");enabled:root.bridge.allowed&&!root.bridge.busy&&tile.modelData.listener_observed&&!tile.modelData.draining;onClicked:root.confirmation={kind:"policy",identity:tile.modelData.identity,interval:tile.policy?null:Number(interval.currentText)}}
                    }
                }
            }
        }
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.historyError;color:root.danger;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:root.bridge.historyError==="PROVIDER_SCHEMA_UNSUPPORTED"?qsTr("Quality history requires explicit schema v8 initialization. No migration performed."):root.bridge.historyError}
        Rectangle {
            Layout.fillWidth:true;visible:!!root.bridge.history;implicitHeight:metricsBody.implicitHeight+24;radius:10
            color:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.05)
            ColumnLayout {
                id:metricsBody
                anchors.fill:parent;anchors.margins:12;spacing:6
                readonly property var history:root.bridge.history
                readonly property var metrics:history?.metrics??null
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;font.bold:true;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:qsTr("Historical quality · %1").arg(metricsBody.history?.destination??"")}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.warning;wrapMode:Text.Wrap;visible:!!metricsBody.history&&metricsBody.history.revision!==metricsBody.history.current_revision;text:qsTr("Profile revision changed. These observations are historical.")}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;wrapMode:Text.Wrap;text:qsTr("%1 attempts · %2 successes · %3 failures").arg(metricsBody.metrics?.samples??0).arg(metricsBody.metrics?.successes??0).arg(metricsBody.metrics?.failures??0)}
                GridLayout {
                    Layout.fillWidth:true;columns:2
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;text:qsTr("Success rate")}
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; color:root.accent;text:metricsBody.metrics?.success_rate_percent==null?"—":root.metric(metricsBody.metrics.success_rate_percent)+"%"}
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;text:qsTr("Consecutive failures")}
                    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; color:root.ink;text:String(metricsBody.metrics?.consecutive_failures??0)+(metricsBody.metrics?.failure_streak_may_be_longer?"+":"")}
                    Repeater {
                        model:[{label:"Min",key:"min_ms"},{label:"Max",key:"max_ms"},{label:"Avg",key:"avg_ms"},{label:"P50",key:"p50_ms"},{label:"P95",key:"p95_ms"}]
                        delegate:RowLayout {
                            required property var modelData
                            Layout.columnSpan:2;Layout.fillWidth:true
                            Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;text:modelData.label}
                            Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; color:root.ink;text:metricsBody.metrics?.latency?.[modelData.key]==null?"—":root.metric(metricsBody.metrics.latency[modelData.key])+" ms"}
                        }
                    }
                }
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;opacity:0.7;wrapMode:Text.Wrap;text:qsTr("Retained exact-session samples only. Latency uses successful observations; historical metrics are not a live route guarantee.")}
            }
        }
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;font.bold:true;text:qsTr("Probe prepared sessions by group")}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;wrapMode:Text.Wrap;text:qsTr("Uses only already prepared Native sessions in the selected group. No automatic creation. Busy or absent members are reported separately.")}
        ThemedComboBox {id:groupPicker;Layout.fillWidth:true;model:root.groupBridge.groups;textRole:"label";onCurrentIndexChanged:root.confirmation=null}
        Ui.Button {Layout.fillWidth:true;foreground:root.accent;bordered:false;background:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.12);text:qsTr("Probe group…");enabled:root.bridge.allowed&&!root.bridge.busy&&DTO.validGroup(root.groupBridge.groups[groupPicker.currentIndex]);onClicked:root.confirmation={kind:"group",group:root.groupBridge.groups[groupPicker.currentIndex]}}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.receipt?.rows;color:root.ink;wrapMode:Text.Wrap;text:qsTr("Accepted: %1 of %2 (not completed)").arg(root.bridge.receipt?.rows?.filter(r=>r.error===null).length??0).arg(root.bridge.receipt?.rows?.length??0)}
        Repeater {
            model:root.bridge.receipt?.rows??[]
            delegate:Text {required property var modelData;Layout.fillWidth:true;color:modelData.error?root.danger:root.accent;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:modelData.profile_id.slice(0,8)+" · "+(modelData.error??qsTr("Accepted"))}
        }
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.confirmation;color:root.ink;wrapMode:Text.Wrap;text:root.confirmation?.kind==="group"?qsTr("Send a diagnostic request through eligible prepared sessions in this group?"):root.confirmation?.interval===null?qsTr("Disable future scheduled probes? An admitted probe may finish."):qsTr("Send a diagnostic now and every %1 seconds until disabled or the session ends?").arg(root.confirmation?.interval??0)}
        RowLayout {
            Layout.fillWidth:true;visible:!!root.confirmation
            Ui.Button {Layout.fillWidth:true;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:qsTr("Cancel");onClicked:root.confirmation=null}
            Ui.Button {Layout.fillWidth:true;foreground:root.accent;bordered:false;background:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.15);text:qsTr("Confirm");enabled:root.bridge.allowed&&!root.bridge.busy&&!!root.confirmation;onClicked:{const c=root.confirmation;root.confirmation=null;if(c.kind==="group"){if(root.groupBridge.groups.some(g=>g.id===c.group.id&&g.revision===c.group.revision))root.bridge.probeGroup(c.group,true)}else root.bridge.setPolicy(c.identity,c.interval,true)}}
        }
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;font.bold:true;text:qsTr("Recent observed health transitions")}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.report;color:root.ink;wrapMode:Text.Wrap;text:qsTr("Sequence %1 · %2 retained (sampled, not a complete audit log)").arg(root.bridge.report?.latest_sequence??0).arg(root.bridge.report?.events.length??0)}
        Repeater {
            model:(root.bridge.report?.events??[]).slice(-10).reverse()
            delegate:Text {required property var modelData;Layout.fillWidth:true;color:root.ink;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:"#"+modelData.sequence+" · "+modelData.identity.profile_id.slice(0,8)+" · "+root.phase(modelData.previous)+" → "+root.phase(modelData.current)}
        }
    }
}
