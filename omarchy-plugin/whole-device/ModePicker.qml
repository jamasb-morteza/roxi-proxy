import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons

ColumnLayout {
    id:root
    required property string mode
    required property bool locked
    signal modeRequested(string mode)
    readonly property color ink:Commons.Color.popups.text
    readonly property bool dark:ink.r+ink.g+ink.b>1.5
    readonly property color accent:dark?"#8bd5b5":"#16694b"
    spacing:8
    Text {Layout.fillWidth:true;text:qsTr("Choose what to connect");font.bold:true;font.pixelSize:15;color:root.ink}
    GridLayout {
        Layout.fillWidth:true;columns:width>=420?2:1;columnSpacing:8;rowSpacing:8
        Repeater {
            model:[
                {id:"desktop",icon:"globe",title:qsTr("Browser & apps"),description:qsTr("Quick connection · no administrator password")},
                {id:"tun",icon:"monitor",title:qsTr("Entire device"),description:qsTr("Network-level connection · administrator approval")}
            ]
            delegate:Controls.Button {
                id:option
                required property var modelData
                readonly property bool chosen:root.mode===modelData.id
                Layout.fillWidth:true;Layout.minimumWidth:0
                implicitHeight:Math.max(84,detail.implicitHeight+24)
                enabled:!root.locked
                padding:12
                hoverEnabled:true
                Accessible.name:modelData.title
                Accessible.description:modelData.description
                onClicked:root.modeRequested(modelData.id)
                background:Rectangle{
                    radius:10
                    color:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,option.chosen?0.09:0.035)
                    border.width:option.chosen?2:1
                    border.color:option.chosen?root.accent:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.18)
                }
                contentItem:RowLayout{
                    spacing:10
                    Rectangle {
                        Layout.preferredWidth:36;Layout.preferredHeight:36
                        Layout.alignment:Qt.AlignVCenter
                        radius:9
                        color:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.07)
                        DeviceIcon {
                            anchors.centerIn:parent
                            width:22;height:22
                            name:option.modelData.icon;ink:option.chosen?root.accent:root.ink
                        }
                    }
                    ColumnLayout{
                        id:detail
                        Layout.fillWidth:true
                        Text{Layout.fillWidth:true;text:option.modelData.title;font.bold:true;font.pixelSize:15;color:option.chosen?root.accent:root.ink;wrapMode:Text.Wrap}
                        Text{Layout.fillWidth:true;text:option.modelData.description;color:root.ink;opacity:0.75;font.pixelSize:12;wrapMode:Text.Wrap}
                    }
                    DeviceIcon {
                        Layout.preferredWidth:18;Layout.preferredHeight:18
                        Layout.alignment:Qt.AlignVCenter
                        name:option.chosen?"check":"circle"
                        ink:option.chosen?root.accent:root.ink
                    }
                }
            }
        }
    }
    Text {Layout.fillWidth:true;color:root.ink;opacity:0.7;wrapMode:Text.Wrap;font.pixelSize:12
        text:root.locked?qsTr("Disconnect before switching connection type."):
            root.mode==="desktop"?qsTr("Only apps that respect desktop proxy settings are covered."):
            qsTr("Covers supported system traffic. Local networks and routing exceptions still apply.")
    }
}
