import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui
import "../dto/NativeDiagnostics.js" as DTO

ColumnLayout {
    id:root
    required property var bridge
    required property var profileBridge
    property var confirmation:null
    readonly property color foreground:Commons.Color.popups.text
    readonly property bool dark:foreground.r+foreground.g+foreground.b>1.5
    readonly property color accent:dark?"#8bd5b5":"#16694b"
    readonly property color danger:dark?"#f4a6a6":"#ad3030"
    readonly property color warning:dark?"#f1cc86":"#86551b"
    readonly property var eligible:profileBridge.profiles.filter(p=>p.engine==="native"&&["socks5","http","https"].includes(p.protocol))
    function startRequest(){
        const p=eligible[profilePicker.currentIndex]
        if(!p||!/^\d{1,5}$/.test(port.text))return null
        const request={instance_id:p.id,profile_id:p.id,revision:p.revision,target:{host:host.text.trim(),port:Number(port.text)}}
        return DTO.validStart(request)?request:null
    }
    Connections {target:root.profileBridge;function onProfilesChanged(){root.confirmation=null}}
    Connections {target:root.bridge;function onSessionsChanged(){root.confirmation=null}}
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Native route diagnostics");font.bold:true;color:root.foreground}
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Prepare a diagnostic for one destination. Results are observations, not permission to route apps.");color:root.foreground;wrapMode:Text.Wrap;opacity:0.7}
    Ui.Button {
        Layout.fillWidth:true;text:root.bridge.busy?qsTr("Reading diagnostics…"):qsTr("Refresh diagnostics")
        bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);foreground:root.foreground;enabled:root.bridge.allowed&&!root.bridge.busy
        onClicked:root.bridge.refresh()
    }
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:root.bridge.checked&&!!root.bridge.error;text:root.bridge.error;color:root.danger;wrapMode:Text.Wrap;textFormat:Text.PlainText}
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:!!root.bridge.notice
        text:root.bridge.notice==="start_accepted"?qsTr("Preparation accepted; no automatic probe."):
            root.bridge.notice==="probe_accepted"?qsTr("Probe accepted. Refresh to read the result."):
            root.bridge.notice==="stop_accepted"?qsTr("Stop accepted. Refresh to confirm removal."):
            root.bridge.notice==="unconfirmed"?qsTr("Request outcome unconfirmed. Refresh and review."):qsTr("Submitting request…")
        color:root.foreground;wrapMode:Text.Wrap
    }
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!!root.bridge.mutationError;text:root.bridge.mutationError;color:root.danger;wrapMode:Text.Wrap;textFormat:Text.PlainText}
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:root.bridge.checked&&!root.bridge.error&&!root.bridge.sessions.length;text:qsTr("No native diagnostic sessions listed.");color:root.foreground;wrapMode:Text.Wrap}
    Repeater {
        model:root.bridge.sessions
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
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:tile.modelData.protocol.toUpperCase()+" · "+(tile.modelData.target?tile.modelData.target.host+":"+tile.modelData.target.port:qsTr("Listener absent"));font.bold:true;color:root.foreground;textFormat:Text.PlainText;wrapMode:Text.Wrap}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Profile %1 · revision %2").arg(tile.modelData.identity.profile_id).arg(tile.modelData.identity.revision);color:root.foreground;textFormat:Text.PlainText;wrapMode:Text.Wrap}
                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth:true
                    text:tile.modelData.draining?qsTr("Draining"):
                        tile.modelData.health==="passed"?qsTr("Passed at last refresh · HTTP %1").arg(tile.modelData.status):
                        tile.modelData.health==="failed"?qsTr("Failed at last refresh · %1").arg(tile.modelData.error_code):
                        tile.modelData.health==="checking"?qsTr("Probe was in progress"):
                        tile.modelData.health==="expired"?qsTr("Observation expired"):qsTr("Not checked")
                    color:tile.modelData.health==="passed"?root.accent:tile.modelData.health==="failed"?root.danger:root.warning
                    wrapMode:Text.Wrap;textFormat:Text.PlainText
                }
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:tile.modelData.age_ms!==null;text:qsTr("Age when read: %1 s · latency: %2").arg((tile.modelData.age_ms/1000).toFixed(1)).arg(tile.modelData.latency_ms===null?"—":tile.modelData.latency_ms+" ms");color:root.foreground;wrapMode:Text.Wrap;opacity:0.7}
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("App routing not authorized");color:root.foreground;opacity:0.7}
                RowLayout {
                    Layout.fillWidth:true;visible:!tile.modelData.draining
                    Ui.Button {Layout.fillWidth:true;text:qsTr("Probe…");bordered:false;background:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.12);foreground:root.accent;enabled:root.bridge.allowed&&!root.bridge.busy&&tile.modelData.listener_observed&&tile.modelData.health!=="checking";onClicked:root.confirmation={operation:"probe",request:tile.modelData.identity}}
                    Ui.Button {Layout.fillWidth:true;text:qsTr("Stop…");bordered:false;background:Qt.rgba(root.danger.r,root.danger.g,root.danger.b,0.10);foreground:root.danger;enabled:root.bridge.allowed&&!root.bridge.busy;onClicked:root.confirmation={operation:"stop",request:tile.modelData.identity}}
                }
            }
        }
    }
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;text:qsTr("Prepare from saved native profile");color:root.foreground;font.bold:true}
    Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;visible:!root.eligible.length;text:qsTr("Refresh saved profiles below, then select a Native SOCKS5, HTTP or HTTPS profile.");color:root.foreground;wrapMode:Text.Wrap}
    ThemedComboBox {id:profilePicker;Layout.fillWidth:true;model:root.eligible;textRole:"label";onCurrentIndexChanged:root.confirmation=null;enabled:root.bridge.allowed&&!root.bridge.busy&&root.eligible.length>0}
    Controls.TextField {
        id:host;Layout.fillWidth:true;placeholderText:qsTr("Destination hostname or IPv4");maximumLength:253
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        color:root.foreground;placeholderTextColor:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.55)
        background:Rectangle{radius:8;color:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.055);border.width:parent.activeFocus?1.5:0;border.color:root.accent}
        onTextChanged:root.confirmation=null
    }
    Controls.TextField {
        id:port;Layout.fillWidth:true;text:"443";maximumLength:5;inputMethodHints:Qt.ImhDigitsOnly
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        color:root.foreground;background:Rectangle{radius:8;color:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.055);border.width:parent.activeFocus?1.5:0;border.color:root.accent}
        onTextChanged:root.confirmation=null
    }
    Ui.Button {
        Layout.fillWidth:true;text:qsTr("Prepare diagnostic…");bordered:false;background:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.12);foreground:root.accent
        enabled:root.bridge.allowed&&!root.bridge.busy&&root.bridge.checked&&!!root.startRequest()
        onClicked:root.confirmation={operation:"start",request:root.startRequest()}
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:root.confirmation!==null
        text:root.confirmation?.operation==="start"?qsTr("Prepare profile %1 for %2:%3? No automatic probe.").arg(root.confirmation.request.profile_id).arg(root.confirmation.request.target.host).arg(root.confirmation.request.target.port):
            root.confirmation?.operation==="probe"?qsTr("Send an HTTPS diagnostic request through this exact session?"):qsTr("Stop this exact session?")
        color:root.foreground;wrapMode:Text.Wrap;textFormat:Text.PlainText
    }
    RowLayout {
        Layout.fillWidth:true;visible:root.confirmation!==null
        Ui.Button {Layout.fillWidth:true;text:qsTr("Cancel");foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);onClicked:root.confirmation=null}
        Ui.Button {
            Layout.fillWidth:true;text:qsTr("Confirm");foreground:root.confirmation?.operation==="stop"?root.danger:root.accent;bordered:false
            background:root.confirmation?.operation==="stop"?Qt.rgba(root.danger.r,root.danger.g,root.danger.b,0.12):Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.15)
            enabled:root.bridge.allowed&&!root.bridge.busy&&root.confirmation!==null
            onClicked:{
                const c=root.confirmation;root.confirmation=null
                if(c.operation==="start"){
                    if(root.eligible.some(p=>p.id===c.request.profile_id&&p.revision===c.request.revision))root.bridge.start(c.request,true)
                }else root.bridge.mutate(c.operation,c.request,true)
            }
        }
    }
}
