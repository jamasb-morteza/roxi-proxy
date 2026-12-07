import QtQuick
import QtQuick.Layouts

RowLayout {
    id: root
    required property string label
    required property string status
    required property color foreground
    required property color accent
    required property color activeColor
    required property color errorColor
    readonly property color markerColor: status === "done" ? accent : status === "running" ? activeColor : status === "failed" ? errorColor : foreground
    spacing: 8

    Rectangle {
        Layout.preferredWidth: 24
        Layout.preferredHeight: 24
        radius: 12
        color: Qt.rgba(root.markerColor.r, root.markerColor.g, root.markerColor.b, 0.13)
        Text {
            anchors.centerIn: parent
            text: root.status === "done" ? "✓" : root.status === "running" ? "…" : root.status === "failed" ? "!" : "○"
            color: root.markerColor
            font.bold: true
            textFormat: Text.PlainText
        }
    }
    Text {
        Layout.fillWidth: true
        text: root.label
        color: root.foreground
        opacity: ["pending", "unreported"].includes(root.status) ? 0.65 : 1
        wrapMode: Text.Wrap
        textFormat: Text.PlainText
    }
    Text {
        Layout.maximumWidth: 108
        text: root.status === "done" ? qsTr("Done") : root.status === "running" ? qsTr("Running")
            : root.status === "failed" ? qsTr("Interrupted") : root.status === "unreported" ? qsTr("Not reported") : qsTr("Pending")
        color: root.markerColor
        opacity: ["pending", "unreported"].includes(root.status) ? 0.65 : 1
        font.pixelSize: 11
        wrapMode: Text.Wrap
        textFormat: Text.PlainText
    }
}
