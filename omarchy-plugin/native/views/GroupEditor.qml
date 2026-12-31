import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui
import "../dto/GroupInventory.js" as DTO

ColumnLayout {
    id:root
    required property var bridge
    required property var profileBridge
    property string operation:""
    property var selected:null
    property var members:[]
    property var confirmation:null
    readonly property color foreground:Commons.Color.popups.text
    readonly property bool dark:foreground.r+foreground.g+foreground.b>1.5
    readonly property color accent:dark?"#8bd5b5":"#16694b"
    readonly property color danger:dark?"#f4a6a6":"#ad3030"
    function open(op,group){
        operation=op;selected=group;confirmation=null
        nameField.text=group?group.label:""
        members=group?group.members.slice():[]
    }
    function close(){
        operation="";selected=null;confirmation=null;members=[]
    }
    function toggle(id,checked){
        if(checked&&!members.includes(id)&&members.length<128)members=members.concat([id])
        else if(!checked)members=members.filter(m=>m!==id)
        confirmation=null
    }
    function makeRequest(){
        if(!operation)return null
        const r=selected?{id:selected.id,revision:selected.revision}:{}
        if(operation==="create"||operation==="rename")r.label=nameField.text.trim()
        if(operation==="replace-members")r.members=members.slice()
        return DTO.validMutation(operation,r)?r:null
    }
    Connections {target:root.bridge;function onGroupsChanged(){root.close()} function onAllowedChanged(){if(!root.bridge.allowed)root.close()}}
    visible:operation!==""
    enabled:bridge.allowed&&!bridge.busy&&bridge.checked&&!bridge.error
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;font.bold:true;color:root.foreground
        text:root.operation==="create"?qsTr("Create group"):root.operation==="rename"?qsTr("Rename group"):root.operation==="delete"?qsTr("Delete group"):qsTr("Edit group members")
    }
    Controls.TextField {
        id:nameField;Layout.fillWidth:true
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        visible:["create","rename"].includes(root.operation)
        placeholderText:qsTr("Group name");maximumLength:160
        onTextChanged:root.confirmation=null
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:root.operation==="delete";color:root.danger;wrapMode:Text.Wrap;textFormat:Text.PlainText
        text:qsTr("Delete %1? Saved profiles will be kept.").arg(root.selected?.label||"")
    }
    ColumnLayout {
        Layout.fillWidth:true;visible:root.operation==="replace-members"
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true;color:root.foreground;wrapMode:Text.Wrap
            text:qsTr("%1 / 128 members. Existing members outside the loaded profile page are preserved.").arg(root.members.length)
        }
        Ui.Button {
            Layout.fillWidth:true;foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065)
            text:qsTr("Load saved profiles")
            enabled:!!root.profileBridge&&!root.profileBridge.busy
            onClicked:root.profileBridge.load(null)
        }
        Repeater {
            model:root.operation==="replace-members"&&root.profileBridge?root.profileBridge.profiles:[]
            delegate:ThemedCheckBox {
                required property var modelData
                Layout.fillWidth:true
                text:modelData.label
                checked:root.members.includes(modelData.id)
                enabled:checked||root.members.length<128
                onClicked:root.toggle(modelData.id,checked)
            }
        }
        Ui.Button {
            Layout.fillWidth:true;foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);text:qsTr("Next profile page")
            visible:!!root.profileBridge&&root.profileBridge.nextAfter!==null
            enabled:!!root.profileBridge&&!root.profileBridge.busy
            onClicked:root.profileBridge.load(root.profileBridge.nextAfter)
        }
        Repeater {
            model:root.operation==="replace-members"?root.members.filter(id=>!root.profileBridge?.profiles.some(p=>p.id===id)):[]
            delegate:RowLayout {
                required property string modelData
                Layout.fillWidth:true
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth:true;color:root.foreground;text:modelData;elide:Text.ElideMiddle;textFormat:Text.PlainText}
                Ui.Button {text:qsTr("Remove");foreground:root.danger;bordered:false;background:Qt.rgba(root.danger.r,root.danger.g,root.danger.b,0.10);onClicked:root.toggle(modelData,false)}
            }
        }
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth:true;visible:root.confirmation!==null;color:root.foreground;wrapMode:Text.Wrap
        text:qsTr("Confirm this change to saved group metadata. No connection will be activated.")
    }
    RowLayout {
        Layout.fillWidth:true
        Ui.Button {Layout.fillWidth:true;text:qsTr("Cancel");foreground:root.foreground;bordered:false;background:Qt.rgba(root.foreground.r,root.foreground.g,root.foreground.b,0.065);onClicked:root.close()}
        Ui.Button {
            Layout.fillWidth:true
            text:root.confirmation?qsTr("Confirm"):qsTr("Review change")
            foreground:root.operation==="delete"?root.danger:root.accent;bordered:false
            background:root.operation==="delete"?Qt.rgba(root.danger.r,root.danger.g,root.danger.b,0.12):Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.14)
            enabled:!!root.makeRequest()
            onClicked:{
                if(!root.confirmation){root.confirmation=root.makeRequest();return}
                const op=root.operation,r=root.confirmation
                if(root.bridge.mutate(op,r,true))root.close()
            }
        }
    }
}
