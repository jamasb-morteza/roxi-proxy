import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui
import "../dto/ApplicationPreflight.js" as DTO

ColumnLayout {
    id:root
    required property var bridge
    required property var profileBridge
    property bool expanded:false
    readonly property color ink:Commons.Color.popups.text
    readonly property bool dark:ink.r+ink.g+ink.b>1.5
    readonly property color accent:dark?"#8bd5b5":"#16694b"
    readonly property color danger:dark?"#f4a6a6":"#ad3030"
    readonly property color warning:dark?"#f1cc86":"#86551b"
    readonly property var profiles:profileBridge.profiles.filter(p=>p.engine==="native"&&["http","https","socks5"].includes(p.protocol))
    function request(){
        const a=bridge.apps[appPicker.currentIndex],p=profiles[profilePicker.currentIndex]
        if(!a||!p||!/^\d{1,5}$/.test(port.text))return null
        const r={application_id:a.id,application_revision:a.revision,profile_id:p.id,profile_revision:p.revision,profile_label:p.label,protocol:p.protocol,host:host.text.trim(),port:Number(port.text),timeout_ms:5000,alternative:alternative.checked}
        return DTO.request(r)?r:null
    }
    Connections {target:root.profileBridge;function onProfilesChanged(){root.bridge.invalidate()}}
    onExpandedChanged:if(!expanded)bridge.invalidate()
    Ui.Button {Layout.fillWidth:true;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:root.expanded?qsTr("Hide application preflight"):qsTr("Application preflight");onClicked:root.expanded=!root.expanded}
    ColumnLayout {
        Layout.fillWidth:true;visible:root.expanded;spacing:8
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;wrapMode:Text.Wrap;text:qsTr("Check one reviewed Native profile before launch. This is a diagnostic only: no app launch, no saved policy change and no direct fallback.")}
        RowLayout {
            Layout.fillWidth:true
            Ui.Button {Layout.fillWidth:true;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:qsTr("Saved apps");enabled:root.bridge.allowed&&!root.bridge.busy;onClicked:root.bridge.load(null)}
            Ui.Button {foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:qsTr("Next page");visible:root.bridge.nextAfter!==null;enabled:root.bridge.allowed&&!root.bridge.busy;onClicked:root.bridge.load(root.bridge.nextAfter)}
        }
        ThemedComboBox {id:appPicker;Layout.fillWidth:true;model:root.bridge.apps;textRole:"label";enabled:root.bridge.allowed&&!root.bridge.busy;onCurrentIndexChanged:root.bridge.invalidate()}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;visible:!root.bridge.apps.length;wrapMode:Text.Wrap;text:qsTr("Add applications using Core CLI first.")}
        ThemedComboBox {id:profilePicker;Layout.fillWidth:true;model:root.profiles;textRole:"label";enabled:root.bridge.allowed&&!root.bridge.busy;onCurrentIndexChanged:root.bridge.invalidate()}
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;visible:!root.profiles.length;wrapMode:Text.Wrap;text:qsTr("Refresh the saved profiles section to choose a Native profile.")}
        Controls.TextField {
            id:host;Layout.fillWidth:true;placeholderText:qsTr("HTTPS destination hostname or IPv4");maximumLength:253;enabled:root.bridge.allowed&&!root.bridge.busy
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            color:root.ink;placeholderTextColor:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.55)
            background:Rectangle{radius:8;color:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.055);border.width:parent.activeFocus?1.5:0;border.color:root.accent}
            onTextChanged:root.bridge.invalidate()
        }
        Controls.TextField {
            id:port;Layout.fillWidth:true;text:"443";maximumLength:5;enabled:root.bridge.allowed&&!root.bridge.busy
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            color:root.ink
            background:Rectangle{radius:8;color:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.055);border.width:parent.activeFocus?1.5:0;border.color:root.accent}
            onTextChanged:root.bridge.invalidate()
        }
        ThemedCheckBox {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; id:alternative;Layout.fillWidth:true;text:qsTr("Try an explicit alternative (once)");enabled:root.bridge.allowed&&!root.bridge.busy;onCheckedChanged:root.bridge.invalidate()}
        Ui.Button {Layout.fillWidth:true;foreground:root.accent;bordered:false;background:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.12);text:root.bridge.busy?qsTr("Working…"):qsTr("Review preflight");enabled:root.bridge.allowed&&!root.bridge.busy&&!!root.request();opacity:enabled?1.0:0.45;onClicked:root.bridge.preview(root.request())}
        Rectangle {
            Layout.fillWidth:true;visible:!!root.bridge.review;implicitHeight:reviewBody.implicitHeight+24;radius:10
            color:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.08)
            ColumnLayout {
                id:reviewBody;anchors.fill:parent;anchors.margins:12;spacing:6
                readonly property var r:root.bridge.review
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;font.bold:true;wrapMode:Text.Wrap;text:qsTr("Review connection check")}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:qsTr("%1 · revision %2").arg(reviewBody.r?.profile_label??"").arg(reviewBody.r?.profile_revision??0)}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:qsTr("Destination: %1").arg(reviewBody.r?.destination??"")}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.warning;wrapMode:Text.Wrap;text:reviewBody.r?.selection==="explicit_alternative"?qsTr("Explicit alternative; saved rule will not change."):qsTr("Saved effective policy: %1").arg(reviewBody.r?.effective_source??"")}
                Ui.Button {Layout.fillWidth:true;foreground:root.accent;bordered:false;background:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.15);text:qsTr("Confirm and send HTTPS probe");enabled:root.bridge.allowed&&!root.bridge.busy&&!!root.bridge.review&&!!root.request();opacity:enabled?1.0:0.45;onClicked:root.bridge.apply(root.request(),true)}
                Ui.Button {Layout.fillWidth:true;foreground:root.ink;bordered:false;background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065);text:qsTr("Cancel review");onClicked:root.bridge.invalidate()}
            }
        }
        Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.error;color:root.danger;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:root.bridge.error}
        Rectangle {
            Layout.fillWidth:true;visible:!!root.bridge.result;implicitHeight:resultBody.implicitHeight+24;radius:10
            color:root.bridge.result?.state==="probe_passed"?Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.08):Qt.rgba(root.danger.r,root.danger.g,root.danger.b,0.08)
            ColumnLayout {
                id:resultBody;anchors.fill:parent;anchors.margins:12;spacing:6
                readonly property var r:root.bridge.result
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;font.bold:true;color:resultBody.r?.state==="probe_passed"?root.accent:root.danger;wrapMode:Text.Wrap;text:resultBody.r?.state==="probe_passed"?qsTr("Diagnostic passed — launch still blocked"):resultBody.r?.state==="invalidated"?qsTr("Policy changed — review again"):qsTr("Diagnostic failed — launch blocked")}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:qsTr("Last attempt: %1 · %2").arg(resultBody.r?.review.profile_label??"").arg(resultBody.r?.review.destination??"")}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.danger;visible:!!resultBody.r?.error_code;wrapMode:Text.Wrap;textFormat:Text.PlainText;text:resultBody.r?.error_code??""}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.ink;visible:!!resultBody.r?.observation;wrapMode:Text.Wrap;text:qsTr("HTTP %1 · %2 ms").arg(resultBody.r?.observation?.status??"").arg(resultBody.r?.observation?.latency_ms??"")}
                Ui.Button {Layout.fillWidth:true;foreground:root.accent;bordered:false;background:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.14);text:qsTr("Choose another profile above");enabled:root.bridge.allowed&&!root.bridge.busy;onClicked:{alternative.checked=true;profilePicker.forceActiveFocus()}}
            }
        }
    }
}
