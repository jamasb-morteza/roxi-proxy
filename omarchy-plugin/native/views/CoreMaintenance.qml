import QtQuick
import QtQuick.Layouts
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id: root
    required property var bridge
    readonly property var plan: bridge.report.maintenance ?? null
    property string action: ""
    property string target: ""
    readonly property var options: {
        const rows = []
        if (!plan) return rows
        if (plan.recovery_version) rows.push({action:"recover",version:plan.recovery_version})
        if (plan.update_version) rows.push({action:"update",version:plan.update_version})
        if (plan.repair_available) rows.push({action:"repair",version:plan.current_version})
        for (const version of plan.rollback_versions) rows.push({action:"rollback",version:version})
        return rows
    }
    visible: options.length > 0 || bridge.maintaining || bridge.maintenanceOutcome !== "" || bridge.report.state === "recovery_required"
    onVisibleChanged: if (!visible) { action = ""; target = "" }
    Connections {
        target: root.bridge
        function onReportChanged() { root.action = ""; root.target = "" }
    }
    function label(value) {
        switch (value) {
        case "update": return qsTr("Update")
        case "repair": return qsTr("Repair")
        case "rollback": return qsTr("Rollback")
        case "recover": return qsTr("Recover")
        default: return ""
        }
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth: true
        text: qsTr("Core maintenance")
        color: Commons.Color.popups.text
        font.bold: true
    }
    Repeater {
        model: root.options
        delegate: Ui.Button {
            required property var modelData
            Layout.fillWidth: true
            text: qsTr("%1 · %2").arg(root.label(modelData.action)).arg(modelData.version)
            foreground: Commons.Color.popups.text
            bordered: false
            background: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.065)
            focusable: true
            enabled: !root.bridge.busy && !root.action
            onClicked: { root.action = modelData.action; root.target = modelData.version }
        }
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth: true
        visible: root.bridge.report.state === "recovery_required" && !root.plan?.recovery_version
        text: qsTr("Recovery could not be verified. Obtain a trusted release and review the installation.")
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth: true
        visible: !!root.action
        text: qsTr("Confirm %1 to version %2? The Core service may stop and restart. Existing settings are preserved.").arg(root.label(root.action)).arg(root.target)
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
    }
    RowLayout {
        Layout.fillWidth: true
        visible: !!root.action
        Ui.Button {
            Layout.fillWidth: true
            text: qsTr("Cancel")
            bordered: false
            background: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.065)
            foreground: Commons.Color.popups.text
            onClicked: { root.action = ""; root.target = "" }
        }
        Ui.Button {
            Layout.fillWidth: true
            text: qsTr("Confirm")
            bordered: false
            background: Qt.rgba(Commons.Color.accent.r, Commons.Color.accent.g, Commons.Color.accent.b, 0.16)
            foreground: Commons.Color.popups.text
            enabled: !root.bridge.busy && !!root.action
            onClicked: {
                const a=root.action, t=root.target
                root.action="";root.target=""
                root.bridge.maintain(a,t,true)
            }
        }
    }
    InstallerProgressCard {
        Layout.fillWidth: true
        visible: root.bridge.maintenanceOutcome !== ""
        heading: qsTr("Core · %1").arg(root.label(root.bridge.maintenanceAction))
        subtitle: qsTr("Target release %1").arg(root.bridge.maintenanceTarget)
        outcome: root.bridge.maintenanceOutcome
        operationActive: outcome === "running" || outcome === "verifying_status"
        elapsedSeconds: root.bridge.maintenanceElapsed
        entries: root.bridge.maintenanceLogs
        stages: [
            {label: qsTr("Apply verified maintenance"), status: outcome === "running" ? "running"
                : outcome === "failed" ? "failed" : "done"},
            {label: qsTr("Confirm version and IPC"), status: outcome === "verifying_status" ? "running"
                : outcome === "confirmed" ? "done" : outcome === "unverified" ? "failed"
                : outcome === "running" ? "pending" : "unreported"}
        ]
        summary: outcome === "running" ? qsTr("Applying verified Core maintenance…")
            : outcome === "verifying_status" ? qsTr("Checking version and service readiness…")
            : outcome === "confirmed" ? qsTr("Maintenance confirmed by IPC and service status.")
            : outcome === "failed" ? qsTr("Maintenance failed (%1). Review refreshed status.").arg(root.bridge.maintenanceError)
            : qsTr("Maintenance result could not be independently confirmed.")
    }
}
