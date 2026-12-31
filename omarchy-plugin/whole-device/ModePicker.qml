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
    Text {font.family: Commons.Style.font.family; Layout.fillWidth:true;text:qsTr("Choose what to connect");font.bold:true;font.pixelSize:Commons.Style.font.title;color:root.ink}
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
                padding:14
                hoverEnabled:true
                Accessible.name:modelData.title
                Accessible.description:modelData.description
                onClicked:root.modeRequested(modelData.id)
                background:Rectangle{
                    radius:12
                    color:option.chosen
                        ? Qt.rgba(root.accent.r,root.accent.g,root.accent.b,option.hovered?0.17:0.13)
                        : Qt.rgba(root.ink.r,root.ink.g,root.ink.b,option.hovered?0.08:0.045)
                    border.width:option.activeFocus?1.5:0
                    border.color:root.accent
                    Behavior on color { ColorAnimation { duration:120 } }
                }
                contentItem:RowLayout{
                    spacing:12
                    Rectangle {
                        Layout.preferredWidth:38;Layout.preferredHeight:38
                        Layout.alignment:Qt.AlignVCenter
                        radius:10
                        color:option.chosen
                            ? Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.18)
                            : Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065)
                        DeviceIcon {
                            anchors.centerIn:parent
                            width:22;height:22
                            name:option.modelData.icon;ink:option.chosen?root.accent:root.ink
                        }
                    }
                    ColumnLayout{
                        id:detail
                        Layout.fillWidth:true
                        Text {font.family: Commons.Style.font.family; Layout.fillWidth:true;text:option.modelData.title;font.bold:true;font.pixelSize:Commons.Style.font.title;color:option.chosen?root.accent:root.ink;wrapMode:Text.Wrap}
                        Text {font.family: Commons.Style.font.family; Layout.fillWidth:true;text:option.modelData.description;color:root.ink;opacity:0.75;font.pixelSize:Commons.Style.font.body;wrapMode:Text.Wrap}
                    }
                    // One radio indicator for both cards: soft ring when idle, filled accent with a dot when chosen.
                    Rectangle {
                        Layout.preferredWidth:18;Layout.preferredHeight:18
                        Layout.alignment:Qt.AlignVCenter
                        radius:9
                        color:option.chosen?root.accent:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,option.hovered?0.16:0.10)
                        Behavior on color { ColorAnimation { duration:120 } }
                        Rectangle {
                            anchors.centerIn:parent
                            width:6;height:6;radius:3
                            visible:option.chosen
                            color:Commons.Color.popups.background
                        }
                    }
                }
            }
        }
    }
    Text {Layout.fillWidth:true;color:root.ink;opacity:0.7;wrapMode:Text.Wrap;font.pixelSize:Commons.Style.font.body
        font.family: Commons.Style.font.family
        text:root.locked?qsTr("Disconnect before switching connection type."):
            root.mode==="desktop"?qsTr("Only apps that respect desktop proxy settings are covered."):
            qsTr("Covers supported system traffic. Local networks and routing exceptions still apply.")
    }
}
