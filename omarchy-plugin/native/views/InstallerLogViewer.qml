import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Ui as Ui

ColumnLayout {
    id: root
    property var entries: []
    required property color foreground
    required property color surface
    required property color accent
    required property color errorColor
    required property color infoColor
    required property color warningColor
    property bool expanded: false
    property bool following: true
    property bool copyMode: false
    property string query: ""
    property string severity: ""
    readonly property var filtered: entries.filter(entry => {
        const needle = query.trim().toLowerCase()
        return (!severity || entry.severity === severity) && (!needle ||
            (entry.code + " " + description(entry.code) + " " + entry.severity + " " + entry.time).toLowerCase().includes(needle))
    })
    readonly property string diagnosticText: filtered.map(e => e.time + " [" + e.severity.toUpperCase() + "] " + description(e.code) + " (" + e.code + ")").join("\n")
    function description(code) {
        switch (code) {
        case "INSTALL_CONSENT_ACCEPTED": return qsTr("Installation approved")
        case "discovering": return qsTr("Checking existing Core")
        case "bundled_payload": return qsTr("Reading bundled release")
        case "downloading": return qsTr("Acquiring signed release")
        case "verifying": return qsTr("Verifying signature and checksums")
        case "installing": return qsTr("Publishing verified files")
        case "installed": return qsTr("Verified files installed")
        case "starting_service": return qsTr("Starting service and checking IPC")
        case "enabling_service": return qsTr("Enabling startup at login")
        case "service_ready": return qsTr("Service readiness reported")
        case "INSTALL_RESULT_RECHECK_REQUIRED": return qsTr("Checking independent Core status")
        case "IPC_READINESS_CONFIRMED": return qsTr("IPC readiness confirmed")
        case "IPC_READINESS_UNVERIFIED": return qsTr("IPC readiness could not be confirmed")
        case "STATUS_RECHECK_COMPLETE": return qsTr("Current status refreshed")
        case "STATUS_RECHECK_FAILED": return qsTr("Status refresh failed")
        case "MAINTENANCE_CONSENT_ACCEPTED": return qsTr("Maintenance approved")
        case "MAINTENANCE_RESULT_RECHECK_REQUIRED": return qsTr("Checking installed version and readiness")
        case "MAINTENANCE_CONFIRMED": return qsTr("Maintenance confirmed")
        case "MAINTENANCE_UNVERIFIED": return qsTr("Maintenance result unverified")
        case "OPERATION_TAKING_LONGER": return qsTr("Operation is taking longer than expected")
        case "SERVICE_NOT_READY": return qsTr("Service did not reach readiness")
        case "SERVICE_COMMAND_FAILED": return qsTr("Service manager command failed")
        case "ARTIFACT_HASH": return qsTr("Artifact checksum mismatch")
        case "BAD_SIGNATURE": return qsTr("Signature verification failed")
        case "HISTORY_UNAVAILABLE": return qsTr("Durable diagnostics unavailable")
        case "applying_maintenance": return qsTr("Applying verified maintenance")
        case "COMMAND_SUCCEEDED": return qsTr("Installer command succeeded; check current Core status")
        case "ENGINE_RESULT_RECHECK_REQUIRED": return qsTr("Checking signed installed engine files")
        case "ENGINE_FILES_CONFIRMED": return qsTr("Installed engine files verified; not started")
        case "ENGINE_FILES_UNVERIFIED": return qsTr("Installed engine files could not be verified")
        case "DOWNLOAD_FAILED": return qsTr("Download failed")
        default: return qsTr("Operation diagnostic")
        }
    }
    function severityColor(value) {
        return value === "error" ? errorColor : value === "success" ? accent : value === "warning" ? warningColor : infoColor
    }
    function followEnd() {
        if (following && expanded && !copyMode) Qt.callLater(() => {
            if (root.following && root.expanded && !root.copyMode) logList.positionViewAtEnd()
        })
    }
    onFilteredChanged: followEnd()
    onExpandedChanged: followEnd()
    onCopyModeChanged: followEnd()

    Ui.Button {
        Layout.fillWidth: true
        text: root.expanded ? qsTr("Hide logs (%1)").arg(root.entries.length) : qsTr("View logs (%1)").arg(root.entries.length)
        bordered: false
        background: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.065)
        focusable: true
        foreground: root.foreground
        onClicked: root.expanded = !root.expanded
    }
    ColumnLayout {
        Layout.fillWidth: true
        visible: root.expanded
        spacing: 6
        Controls.TextField {
            Layout.fillWidth: true
            text: root.query
            onTextEdited: root.query = text
            placeholderText: qsTr("Search diagnostics")
            color: root.foreground
            placeholderTextColor: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.65)
            background: Rectangle { radius: 8; color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.055); border.width: parent.activeFocus ? 1.5 : 0; border.color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.42) }
        }
        ThemedComboBox {
            Layout.fillWidth: true
            foreground: root.foreground
            surface: root.surface
            model: [qsTr("All severities"), qsTr("Info"), qsTr("Success"), qsTr("Warning"), qsTr("Error")]
            currentIndex: ["", "info", "success", "warning", "error"].indexOf(root.severity)
            onActivated: root.severity = ["", "info", "success", "warning", "error"][currentIndex]
        }
        RowLayout {
            Layout.fillWidth: true
            Ui.Button {
                Layout.fillWidth: true
                text: root.following ? qsTr("Pause follow") : qsTr("Resume follow")
                bordered: false
                background: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.065)
                foreground: root.foreground
                focusable: true
                onClicked: {
                    root.following = !root.following
                    root.followEnd()
                }
            }
            Ui.Button {
                Layout.fillWidth: true
                text: root.copyMode ? qsTr("Timeline") : qsTr("Select / copy")
                bordered: false
                background: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.065)
                foreground: root.foreground
                focusable: true
                onClicked: root.copyMode = !root.copyMode
            }
        }
        Text {
            Layout.fillWidth: true
            text: qsTr("%1 / %2 events · UTC · sanitized diagnostics").arg(root.filtered.length).arg(root.entries.length)
            color: root.foreground
            opacity: 0.75
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 148
            visible: !root.copyMode
            radius: 10
            color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.045)
            ListView {
                id: logList
                anchors.fill: parent
                anchors.margins: 8
                clip: true
                spacing: 6
                model: root.filtered
                onMovementStarted: root.following = false
                Controls.ScrollBar.vertical: Controls.ScrollBar {
                    onPressedChanged: if (pressed) root.following = false
                }
                delegate: RowLayout {
                    required property var modelData
                    width: logList.width
                    Text {
                        text: modelData.time.slice(11, 19)
                        color: root.foreground
                        opacity: 0.7
                        font.family: "monospace"
                        font.pixelSize: 11
                        textFormat: Text.PlainText
                    }
                    Text {
                        text: modelData.severity.toUpperCase()
                        color: root.severityColor(modelData.severity)
                        font.pixelSize: 11
                        font.bold: true
                        textFormat: Text.PlainText
                    }
                    Text {
                        Layout.fillWidth: true
                        text: root.description(modelData.code) + (root.description(modelData.code) === qsTr("Operation diagnostic") ? " · " + modelData.code : "")
                        color: root.foreground
                        font.family: "monospace"
                        font.pixelSize: 11
                        wrapMode: Text.WrapAnywhere
                        textFormat: Text.PlainText
                    }
                }
            }
            Text {
                anchors.centerIn: parent
                visible: root.filtered.length === 0
                text: qsTr("No matching events")
                color: root.foreground
                opacity: 0.7
                textFormat: Text.PlainText
            }
        }
        Controls.ScrollView {
            Layout.fillWidth: true
            Layout.preferredHeight: 148
            visible: root.copyMode
            clip: true
            Controls.TextArea {
                readOnly: true
                selectByMouse: true
                textFormat: TextEdit.PlainText
                wrapMode: TextEdit.WrapAnywhere
                color: root.foreground
                font.family: "monospace"
                font.pixelSize: 11
                background: Rectangle { radius: 8; color: root.surface }
                text: root.diagnosticText
            }
        }
        Text {
            Layout.fillWidth: true
            visible: root.copyMode
            text: qsTr("Select text and use Ctrl+C to copy. Only allowlisted events and error codes are included.")
            color: root.foreground
            wrapMode: Text.Wrap
            textFormat: Text.PlainText
        }
    }
}
