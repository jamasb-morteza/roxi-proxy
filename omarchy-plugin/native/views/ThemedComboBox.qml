import QtQuick
import QtQuick.Controls as Controls
import qs.Commons as Commons

Controls.ComboBox {
    id: control
    readonly property color foreground: Commons.Color.popups.text
    readonly property color surface: Commons.Color.popups.background
    readonly property bool dark: foreground.r + foreground.g + foreground.b > 1.5
    readonly property color tint: Qt.rgba(foreground.r, foreground.g, foreground.b, 0.055)
    readonly property color stroke: Qt.rgba(foreground.r, foreground.g, foreground.b, 0.18)
    readonly property color highlightFill: Qt.rgba(foreground.r, foreground.g, foreground.b, 0.14)

    implicitHeight: Math.max(32, Commons.Style.font.body + 16)
    leftPadding: 10
    rightPadding: 28
    opacity: enabled ? 1.0 : 0.45

    contentItem: Text {
        leftPadding: 0
        rightPadding: 0
        text: control.displayText
        textFormat: Text.PlainText
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        color: control.foreground
        verticalAlignment: Text.AlignVCenter
        horizontalAlignment: control.LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
        elide: Text.ElideRight
    }

    indicator: Text {
        x: control.LayoutMirroring.enabled ? 10 : control.width - width - 10
        y: (control.height - height) / 2
        text: "▾"
        textFormat: Text.PlainText
        color: control.foreground
        opacity: 0.75
        font.pixelSize: Commons.Style.font.body
    }

    background: Rectangle {
        radius: 6
        color: control.pressed || control.popup.visible ? control.highlightFill : control.tint
        border.width: 1
        border.color: control.activeFocus || control.popup.visible
            ? Qt.rgba(control.foreground.r, control.foreground.g, control.foreground.b, 0.42)
            : control.stroke
    }

    delegate: Controls.ItemDelegate {
        id: optionRow
        required property var modelData
        required property int index
        width: control.width
        highlighted: control.highlightedIndex === index
        contentItem: Text {
            text: control.textRole && optionRow.modelData && typeof optionRow.modelData === "object"
                ? String(optionRow.modelData[control.textRole] ?? "")
                : String(optionRow.modelData ?? "")
            textFormat: Text.PlainText
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            color: control.foreground
            verticalAlignment: Text.AlignVCenter
            horizontalAlignment: control.LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
            elide: Text.ElideRight
        }
        background: Rectangle {
            radius: 4
            color: optionRow.highlighted ? control.highlightFill : "transparent"
        }
    }

    popup: Controls.Popup {
        y: control.height + 2
        width: control.width
        implicitHeight: Math.min(contentItem.implicitHeight + 8, 220)
        padding: 4

        contentItem: ListView {
            clip: true
            implicitHeight: contentHeight
            model: control.popup.visible ? control.delegateModel : null
            currentIndex: control.highlightedIndex
            boundsBehavior: Flickable.StopAtBounds
            Controls.ScrollIndicator.vertical: Controls.ScrollIndicator {}
        }

        background: Rectangle {
            radius: 6
            color: control.surface
            border.width: 1
            border.color: control.stroke
        }
    }
}
