import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui
import "../dto/OperationHistory.js" as OperationHistory
import "../dto/TransferProgress.js" as TransferProgress

ColumnLayout {
    id: root
    required property var bridge
    property bool expanded: false
    readonly property alias logViewer: savedLogs
    readonly property var records: (bridge.operationHistory?.records ?? []).slice().reverse()
    property double selectedId: 0
    readonly property var selected: records.find(r => r.id === selectedId) ?? records[0] ?? null
    readonly property color ink: Commons.Color.popups.text
    spacing: 6
    visible: records.length > 0
    function operationLabel(kind) {
        switch (kind) {
        case "install": return qsTr("Install")
        case "update": return qsTr("Update")
        case "repair": return qsTr("Repair")
        case "rollback": return qsTr("Rollback")
        case "recover": return qsTr("Recovery")
        default: return qsTr("Operation")
        }
    }
    function outcomeLabel(outcome) {
        return outcome === "succeeded" ? qsTr("Command succeeded") : outcome === "failed" ? qsTr("Failed") : qsTr("Unfinished record")
    }
    Ui.Button {
        Layout.fillWidth: true
        text: root.expanded ? qsTr("Hide installation history (%1)").arg(root.records.length)
            : qsTr("Installation history (%1)").arg(root.records.length)
        bordered: false
        background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
        focusable: true
        foreground: root.ink
        onClicked: root.expanded = !root.expanded
    }
    ColumnLayout {
        Layout.fillWidth: true
        visible: root.expanded && root.selected !== null
        spacing: 6
        ThemedComboBox {
            Layout.fillWidth: true
            model: root.records.map(r => "#" + r.id + " · " + root.operationLabel(r.kind) + " " + (r.version ?? "") + " · " + root.outcomeLabel(r.outcome))
            currentIndex: root.records.findIndex(r => r.id === root.selected?.id)
            onActivated: root.selectedId = root.records[currentIndex].id
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            text: root.selected ? new Date(root.selected.updated_at_ms).toISOString() + " · " + root.outcomeLabel(root.selected.outcome) : ""
            color: Commons.Color.popups.text
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: !!root.selected?.transfer
            text: {
                const t = root.selected?.transfer
                return t ? qsTr("Last recorded transfer: %1 · %2").arg(t.file).arg(TransferProgress.formatBytes(t.received)
                    + (t.total === null ? "" : " / " + TransferProgress.formatBytes(t.total))) : ""
            }
            color: Commons.Color.popups.text
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            text: qsTr("Saved observations, not live service state. An unfinished record may be interrupted. Refresh Core status for the latest snapshot.")
            color: Commons.Color.popups.text
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
        Ui.Button {
            Layout.fillWidth: true
            text: qsTr("Refresh history and Core status")
            enabled: !root.bridge.busy
            bordered: false
            background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
            focusable: true
            foreground: root.ink
            onClicked: root.bridge.refresh()
        }
        InstallerLogViewer {
            id: savedLogs
            Layout.fillWidth: true
            entries: OperationHistory.entries(root.selected)
            foreground: Commons.Color.popups.text
            surface: Commons.Color.popups.background
            readonly property bool dark: foreground.r + foreground.g + foreground.b > 1.5
            accent: dark ? "#8bd5b5" : "#16694b"
            errorColor: dark ? "#f4a6a6" : "#ad3030"
            infoColor: dark ? "#93c5fd" : "#235ba1"
            warningColor: dark ? "#f1cc86" : "#86551b"
        }
    }
}
