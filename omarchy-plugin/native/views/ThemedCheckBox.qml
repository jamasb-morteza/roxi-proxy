import QtQuick
import QtQuick.Controls as Controls
import qs.Commons as Commons

// Shell-themed check box: a soft tonal square that fills with the accent when checked,
// label in the shell font. Keeps the stock CheckBox API (text, checked, toggled, clicked).
Controls.CheckBox {
    id: root
    property color ink: Commons.Color.popups.text
    property color accent: Commons.Color.accent

    spacing: Commons.Style.space(10)
    padding: Commons.Style.space(2)
    font.family: Commons.Style.font.family
    font.pixelSize: Commons.Style.font.body
    opacity: enabled ? 1 : 0.45

    indicator: Rectangle {
        implicitWidth: Commons.Style.space(18)
        implicitHeight: Commons.Style.space(18)
        x: root.mirrored ? root.width - width - root.leftPadding : root.leftPadding
        y: root.topPadding + (root.availableHeight - height) / 2
        radius: Commons.Style.space(5)
        color: root.checked
            ? root.accent
            : Qt.rgba(root.ink.r, root.ink.g, root.ink.b, root.hovered ? 0.14 : 0.09)
        border.width: root.visualFocus ? 1.5 : 0
        border.color: root.accent
        Text {
            anchors.centerIn: parent
            visible: root.checked
            text: "󰄬"
            textFormat: Text.PlainText
            color: Commons.Color.popups.background
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.bodySmall
            font.bold: true
        }
    }

    contentItem: Text {
        leftPadding: root.mirrored ? 0 : root.indicator.width + root.spacing
        rightPadding: root.mirrored ? root.indicator.width + root.spacing : 0
        text: root.text
        textFormat: Text.PlainText
        font: root.font
        color: root.ink
        wrapMode: Text.Wrap
        verticalAlignment: Text.AlignVCenter
        horizontalAlignment: root.mirrored ? Text.AlignRight : Text.AlignLeft
    }
}
