import QtQuick
import QtQuick.Layouts
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id: root
    required property var bridge
    readonly property var service: bridge.report.service ?? null
    readonly property color ink: Commons.Color.popups.text
    readonly property bool dark: ink.r + ink.g + ink.b > 1.5
    readonly property color accent: dark ? "#8bd5b5" : "#16694b"
    property string confirmation: ""
    spacing: 6
    visible: service !== null || bridge.managing || bridge.serviceOutcome !== ""
    onVisibleChanged: if (!visible) confirmation = ""
    Connections {
        target: root.bridge
        function onReportChanged() { root.confirmation = "" }
    }
    function label(action) {
        switch (action) {
        case "start": return qsTr("Start")
        case "stop": return qsTr("Stop")
        case "restart": return qsTr("Restart")
        case "enable": return qsTr("Enable autostart")
        case "disable": return qsTr("Disable autostart")
        default: return ""
        }
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth: true
        text: qsTr("Core service")
        color: Commons.Color.popups.text
        font.bold: true
    }
    Repeater {
        model: root.service ? [
            qsTr("Ownership: %1").arg(root.service.ownership),
            qsTr("Service: %1").arg(root.service.active ?? qsTr("Unknown")),
            qsTr("Installed version: %1").arg(root.service.version ?? qsTr("Unknown")),
            qsTr("Main PID: %1").arg(root.service.main_pid ?? "—"),
            qsTr("IPC: %1").arg(root.service.ipc_protocol ?? "—"),
            qsTr("Autostart: %1").arg(root.service.enabled === null ? qsTr("Unknown") : root.service.enabled ? qsTr("Enabled") : qsTr("Disabled"))
        ] : []
        delegate: Text {
            required property string modelData
            Layout.fillWidth: true
            text: modelData
            color: Commons.Color.popups.text
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth: true
        visible: !!root.service?.detail
        text: root.service?.detail === "TRUST_NOT_CONFIGURED"
            ? qsTr("Service actions require a signed release build.")
            : qsTr("Service controls unavailable: %1").arg(root.service?.detail || "")
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
        opacity: 0.75
        wrapMode: Text.Wrap
    }
    Flow {
        Layout.fillWidth: true
        spacing: 6
        Repeater {
            model: root.service?.actions ?? []
            delegate: Ui.Button {
                required property string modelData
                text: root.label(modelData)
                foreground: root.ink
                bordered: false
                background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
                focusable: true
                enabled: !root.bridge.busy && !root.confirmation
                opacity: enabled ? 1.0 : 0.45
                onClicked: root.confirmation = modelData
            }
        }
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth: true
        visible: !!root.confirmation
        text: qsTr("Confirm %1? Stop or restart can interrupt connections; autostart changes do not stop the running service.").arg(root.label(root.confirmation))
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
        wrapMode: Text.Wrap
    }
    RowLayout {
        Layout.fillWidth: true
        visible: !!root.confirmation
        spacing: 6
        Ui.Button {
            Layout.fillWidth: true
            text: qsTr("Cancel")
            bordered: false
            background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
            foreground: root.ink
            onClicked: root.confirmation = ""
        }
        Ui.Button {
            Layout.fillWidth: true
            text: qsTr("Confirm")
            bordered: false
            background: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.16)
            foreground: root.accent
            enabled: !root.bridge.busy && !!root.confirmation
            opacity: enabled ? 1.0 : 0.45
            onClicked: {
                const action = root.confirmation
                root.confirmation = ""
                root.bridge.manage(action, true)
            }
        }
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth: true
        visible: root.bridge.serviceOutcome !== ""
        text: root.bridge.serviceOutcome === "running" ? qsTr("Applying service operation…")
            : root.bridge.serviceOutcome === "verifying_status" ? qsTr("Checking service status…")
            : root.bridge.serviceOutcome === "confirmed" ? qsTr("Service operation confirmed by refreshed status.")
            : root.bridge.serviceOutcome === "failed" ? qsTr("Service operation failed (%1). Review current status.").arg(root.bridge.serviceError)
            : qsTr("Service operation result could not be independently confirmed.")
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
    }
}
